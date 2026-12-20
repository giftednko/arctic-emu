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

        constexpr uefi::status warn_delete_failure = 2;

        uefi::time time_of(const std::filesystem::path& file)
        {
            std::error_code error{};
            const auto written = std::filesystem::last_write_time(file, error);
            if (error)
            {
                return uefi::to_time(std::chrono::system_clock::now());
            }

            return uefi::to_time(std::chrono::time_point_cast<std::chrono::system_clock::duration>(
                std::chrono::clock_cast<std::chrono::system_clock>(written)));
        }

        // EFI_FILE_INFO of a file of the host. The root of the volume has no name.
        std::vector<std::byte> file_info(const impl& firmware, const std::filesystem::path& file)
        {
            std::error_code error{};
            const auto directory = std::filesystem::is_directory(uefi::openable(file), error);
            const auto size = directory ? 0 : std::filesystem::file_size(uefi::openable(file), error);
            const auto name = file == firmware.partition ? std::u16string{} : file.filename().u16string();

            std::vector<std::byte> info(uefi::file::info_file_name + (name.size() + 1) * sizeof(char16_t));
            const auto put = [&](const uint64_t offset, const auto& value) { std::memcpy(info.data() + offset, &value, sizeof(value)); };
            const auto stamp = time_of(file);
            put(uefi::file::info_size, static_cast<uint64_t>(info.size()));
            put(uefi::file::info_file_size, static_cast<uint64_t>(size));
            put(uefi::file::info_physical_size, static_cast<uint64_t>((size + 0xFFF) & ~uint64_t{0xFFF}));
            put(uefi::file::info_create_time, stamp);
            put(uefi::file::info_last_access_time, stamp);
            put(uefi::file::info_modification_time, stamp);
            put(uefi::file::info_attribute, directory ? uefi::file::attribute_directory : uefi::file::attribute_archive);
            std::memcpy(info.data() + uefi::file::info_file_name, name.data(), name.size() * sizeof(char16_t));
            return info;
        }

        uefi::status write_sized(impl& firmware, const std::vector<std::byte>& data, const uint64_t size_pointer, const uint64_t buffer)
        {
            const auto available = firmware.read<uint64_t>(size_pointer);
            firmware.write<uint64_t>(size_pointer, data.size());
            if (available < data.size())
            {
                return uefi::buffer_too_small;
            }
            if (buffer == 0)
            {
                return uefi::invalid_parameter;
            }
            firmware.emu.write_memory(buffer, data.data(), data.size());
            return uefi::success;
        }

        std::optional<std::filesystem::path> resolve(const impl& firmware, const std::filesystem::path& from,
                                                     const std::u16string_view name)
        {
            auto current = name.starts_with(u'\\') ? firmware.partition : from;
            for (size_t start = 0; start < name.size();)
            {
                auto end = name.find(u'\\', start);
                end = end == std::u16string_view::npos ? name.size() : end;
                const auto part = name.substr(start, end - start);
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
                    const auto candidate = entry.path().filename().string();
                    if (std::ranges::equal(candidate, wanted, [](const char a, const char b) {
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

    uint64_t uefi_emulator::impl::open_guest_file(open_file state)
    {
        const auto object = this->allocate_firmware(uefi::file::size);
        this->write<uint64_t>(object, uefi::file::revision_value);
        for (size_t i = 0; i < uefi::file::names.size(); ++i)
        {
            this->write<uint64_t>(object + uefi::file::first_service + i * 8, this->read<uint64_t>(this->file_services + i * 8));
        }

        if (state.directory)
        {
            std::error_code error{};
            for (const auto& entry : std::filesystem::directory_iterator(uefi::openable(state.host), error))
            {
                state.entries.push_back(state.host / entry.path().filename());
            }
            std::ranges::sort(state.entries);
        }
        this->files[object] = std::move(state);
        return object;
    }

    void uefi_emulator::impl::build_console()
    {
        // What the program writes goes to whoever listens, and else to the standard output.
        const auto print = [this](const std::u16string& text) {
            const auto bytes = uefi::to_utf8(text);
            if (this->callbacks.on_console)
            {
                this->callbacks.on_console(bytes);
            }
            else
            {
                fwrite(bytes.data(), 1, bytes.size(), stdout);
                fflush(stdout);
            }
        };

        this->console_out = this->allocate_firmware(uefi::text_output::size);
        const auto mode = this->allocate_firmware(uefi::text_output::mode_size);
        this->write<int32_t>(mode + uefi::text_output::mode_max_mode, 1);
        this->write<int32_t>(mode + uefi::text_output::mode_attribute, 0x07);
        this->write<uint8_t>(mode + uefi::text_output::mode_cursor_visible, 1);
        this->write<uint64_t>(this->console_out + uefi::text_output::mode, mode);

        std::map<std::string_view, handler> output{};
        output["Reset"] = [](call&) { return uefi::success; };
        output["OutputString"] = [this, print, mode](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto text = this->read_string(c.arg(1), 0x10000);
            print(text);
            auto column = this->read<int32_t>(mode + uefi::text_output::mode_cursor_column);
            auto row = this->read<int32_t>(mode + uefi::text_output::mode_cursor_row);
            for (const auto unit : text)
            {
                if (unit == u'\r')
                {
                    column = 0;
                }
                else if (unit == u'\n')
                {
                    row = std::min<int32_t>(row + 1, uefi::text_output::rows - 1);
                }
                else if (++column >= static_cast<int32_t>(uefi::text_output::columns))
                {
                    column = 0;
                    row = std::min<int32_t>(row + 1, uefi::text_output::rows - 1);
                }
            }
            this->write<int32_t>(mode + uefi::text_output::mode_cursor_column, column);
            this->write<int32_t>(mode + uefi::text_output::mode_cursor_row, row);
            return uefi::success;
        };
        output["TestString"] = [](call&) { return uefi::success; };
        output["QueryMode"] = [this](call& c) {
            if (c.arg(1) != 0)
            {
                return uefi::unsupported;
            }
            if (c.arg(2) != 0)
            {
                this->write<uint64_t>(c.arg(2), uefi::text_output::columns);
            }
            if (c.arg(3) != 0)
            {
                this->write<uint64_t>(c.arg(3), uefi::text_output::rows);
            }
            return uefi::success;
        };
        output["SetMode"] = [](call& c) { return c.arg(1) == 0 ? uefi::success : uefi::unsupported; };
        output["SetAttribute"] = [this, mode](call& c) {
            this->write<int32_t>(mode + uefi::text_output::mode_attribute, static_cast<int32_t>(c.arg(1)));
            return uefi::success;
        };
        const auto home = [this, mode](call&) {
            this->write<int32_t>(mode + uefi::text_output::mode_cursor_column, 0);
            this->write<int32_t>(mode + uefi::text_output::mode_cursor_row, 0);
            return uefi::success;
        };
        output["ClearScreen"] = home;
        output["SetCursorPosition"] = [this, mode](call& c) {
            if (c.arg(1) >= uefi::text_output::columns || c.arg(2) >= uefi::text_output::rows)
            {
                return uefi::unsupported;
            }
            this->write<int32_t>(mode + uefi::text_output::mode_cursor_column, static_cast<int32_t>(c.arg(1)));
            this->write<int32_t>(mode + uefi::text_output::mode_cursor_row, static_cast<int32_t>(c.arg(2)));
            return uefi::success;
        };
        output["EnableCursor"] = [this, mode](call& c) {
            this->write<uint8_t>(mode + uefi::text_output::mode_cursor_visible, c.arg(1) != 0 ? 1 : 0);
            return uefi::success;
        };
        this->fill_table(this->console_out, 0, "ConOut", uefi::text_output::names, output);

        // The keys are those the firmware's driver reads from the machine's keyboard.
        this->console_in = this->allocate_firmware(uefi::text_input::size);
        std::map<std::string_view, handler> reading{};
        reading["Reset"] = [this](call&) {
            this->read_console_keys();
            this->console_keys = {};
            this->events[this->key_event].signaled = false;
            return uefi::success;
        };
        reading["ReadKeyStroke"] = [this](call& c) {
            this->service_input(this->machine_time());
            this->read_console_keys();
            auto& waiting = this->console_keys.keys;
            if (waiting.empty())
            {
                this->pass_a_moment();
                return uefi::not_ready;
            }
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto [scan, character] = waiting.front();
            waiting.pop_front();
            this->write<uint16_t>(c.arg(1), scan);
            this->write<char16_t>(c.arg(1) + sizeof(uint16_t), character);
            this->events[this->key_event].signaled = !waiting.empty();
            return uefi::success;
        };
        this->fill_table(this->console_in, 0, "ConIn", uefi::text_input::names, reading);
        const auto wait_for_key = this->allocate_firmware(0x10);
        this->events[wait_for_key] = event{};
        this->key_event = wait_for_key;
        this->write<uint64_t>(this->console_in + uefi::text_input::wait_for_key, wait_for_key);

        uint64_t out_handle{};
        this->install_protocol(out_handle, uefi::guids::simple_text_output, this->console_out);
        uint64_t in_handle{};
        this->install_protocol(in_handle, uefi::guids::simple_text_input, this->console_in);

        this->write<uint64_t>(this->system_table + uefi::system_table::console_in_handle, in_handle);
        this->write<uint64_t>(this->system_table + uefi::system_table::con_in, this->console_in);
        this->write<uint64_t>(this->system_table + uefi::system_table::console_out_handle, out_handle);
        this->write<uint64_t>(this->system_table + uefi::system_table::con_out, this->console_out);
        this->write<uint64_t>(this->system_table + uefi::system_table::standard_error_handle, out_handle);
        this->write<uint64_t>(this->system_table + uefi::system_table::std_err, this->console_out);
    }

    void uefi_emulator::impl::add_block_device(uint64_t& handle, const uint64_t first_sector, const uint64_t sectors,
                                               const bool is_partition)
    {
        const auto media = this->allocate_firmware(uefi::block_io::media_size);
        this->write<uint32_t>(media + uefi::block_io::media_id, uefi::block_io::the_media_id);
        this->write<uint8_t>(media + uefi::block_io::media_present, 1);
        this->write<uint8_t>(media + uefi::block_io::logical_partition, is_partition ? 1 : 0);
        this->write<uint32_t>(media + uefi::block_io::block_size, static_cast<uint32_t>(uefi::virtual_disk::sector_size));
        this->write<uint64_t>(media + uefi::block_io::last_block, sectors - 1);
        this->write<uint32_t>(media + uefi::block_io::logical_blocks_per_physical_block, 1);

        const auto blocks = this->allocate_firmware(uefi::block_io::size);
        this->write<uint64_t>(blocks, uefi::block_io::revision_value);
        this->write<uint64_t>(blocks + uefi::block_io::media, media);
        for (size_t i = 0; i < uefi::block_io::names.size(); ++i)
        {
            this->write<uint64_t>(blocks + uefi::block_io::first_service + i * 8, this->read<uint64_t>(this->block_services + i * 8));
        }

        const auto bytes = this->allocate_firmware(uefi::disk_io::size);
        this->write<uint64_t>(bytes, uefi::disk_io::revision_value);
        for (size_t i = 0; i < uefi::disk_io::names.size(); ++i)
        {
            this->write<uint64_t>(bytes + uefi::disk_io::first_service + i * 8, this->read<uint64_t>(this->disk_services + i * 8));
        }

        const block_device device{.first_sector = first_sector, .sectors = sectors};
        this->block_devices[blocks] = device;
        this->block_devices[bytes] = device;
        this->install_protocol(handle, uefi::guids::block_io, blocks);
        this->install_protocol(handle, uefi::guids::disk_io, bytes);
    }

    void uefi_emulator::impl::build_disk_services()
    {
        constexpr auto sector_size = uefi::virtual_disk::sector_size;
        const auto note_write = [this](call& c, const uint64_t sector, const uint64_t count, const bool partition) {
            if (!this->observations.empty())
            {
                auto& last = this->observations.back();
                if (last.what == uefi_observation::kind::disk_written && last.address + last.size == sector)
                {
                    last.size += count;
                    return;
                }
            }
            this->observe(uefi_observation{.what = uefi_observation::kind::disk_written,
                                           .actor = c.caller(),
                                           .target = partition ? "the system partition" : "the disk",
                                           .address = sector,
                                           .size = count});
        };

        // ReadBlocks and WriteBlocks(This, MediaId, Lba, BufferSize, Buffer)
        const auto transfer_blocks = [this, note_write](call& c, const bool write) {
            const auto device = this->block_devices.find(c.arg(0));
            if (device == this->block_devices.end())
            {
                return uefi::invalid_parameter;
            }
            if (c.arg(1) != uefi::block_io::the_media_id)
            {
                return uefi::media_changed;
            }
            if (c.arg(3) % sector_size != 0)
            {
                return uefi::bad_buffer_size;
            }

            const auto count = c.arg(3) / sector_size;
            if (c.arg(2) > device->second.sectors || count > device->second.sectors - c.arg(2) || (count != 0 && c.arg(4) == 0))
            {
                return uefi::invalid_parameter;
            }

            std::vector<std::byte> data(static_cast<size_t>(c.arg(3)));
            const auto sector = device->second.first_sector + c.arg(2);
            if (data.empty())
            {
                return uefi::success;
            }
            if (write)
            {
                this->emu.read_memory(c.arg(4), data.data(), data.size());
                this->disk->write(sector, data);
                note_write(c, c.arg(2), count, device->second.first_sector != 0);
                return uefi::success;
            }

            if (!this->disk->read(sector, data))
            {
                this->note_unreadable_file();
                return uefi::device_error;
            }
            this->emu.write_memory(c.arg(4), data.data(), data.size());

            // A program with a file system of its own reads the disk and no file: which file it is the disk knows.
            for (const auto owner : this->disk->owners_of(sector, count))
            {
                if (owner != this->last_owner_read)
                {
                    this->last_owner_read = owner;
                    this->log.print(color::dark_gray, "UEFI: %s read sectors of %s\n", c.caller().c_str(), this->last_owner_read.c_str());
                }
            }
            return uefi::success;
        };

        std::map<std::string_view, handler> blocks{};
        blocks["Reset"] = [](call&) { return uefi::success; };
        blocks["ReadBlocks"] = [transfer_blocks](call& c) { return transfer_blocks(c, false); };
        blocks["WriteBlocks"] = [transfer_blocks](call& c) { return transfer_blocks(c, true); };
        blocks["FlushBlocks"] = [](call&) { return uefi::success; };
        this->block_services = this->allocate_firmware(uefi::block_io::names.size() * 8);
        this->fill_table(this->block_services, 0, "BlockIo", uefi::block_io::names, blocks);

        // ReadDisk and WriteDisk(This, MediaId, Offset, BufferSize, Buffer): bytes anywhere on the device.
        const auto transfer_bytes = [this, note_write](call& c, const bool write) {
            const auto device = this->block_devices.find(c.arg(0));
            if (device == this->block_devices.end())
            {
                return uefi::invalid_parameter;
            }
            if (c.arg(1) != uefi::block_io::the_media_id)
            {
                return uefi::media_changed;
            }

            const auto size = device->second.sectors * sector_size;
            if (c.arg(2) > size || c.arg(3) > size - c.arg(2) || (c.arg(3) != 0 && c.arg(4) == 0))
            {
                return uefi::invalid_parameter;
            }
            if (c.arg(3) == 0)
            {
                return uefi::success;
            }

            const auto first = c.arg(2) / sector_size;
            const auto last = (c.arg(2) + c.arg(3) - 1) / sector_size;
            const auto within = static_cast<size_t>(c.arg(2) % sector_size);
            std::vector<std::byte> data(static_cast<size_t>((last - first + 1) * sector_size));
            if (!this->disk->read(device->second.first_sector + first, data))
            {
                this->note_unreadable_file();
                return uefi::device_error;
            }

            if (write)
            {
                this->emu.read_memory(c.arg(4), data.data() + within, static_cast<size_t>(c.arg(3)));
                this->disk->write(device->second.first_sector + first, data);
                note_write(c, first, last - first + 1, device->second.first_sector != 0);
                return uefi::success;
            }

            this->emu.write_memory(c.arg(4), data.data() + within, static_cast<size_t>(c.arg(3)));
            return uefi::success;
        };

        std::map<std::string_view, handler> bytes{};
        bytes["ReadDisk"] = [transfer_bytes](call& c) { return transfer_bytes(c, false); };
        bytes["WriteDisk"] = [transfer_bytes](call& c) { return transfer_bytes(c, true); };
        this->disk_services = this->allocate_firmware(uefi::disk_io::names.size() * 8);
        this->fill_table(this->disk_services, 0, "DiskIo", uefi::disk_io::names, bytes);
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
        this->partition = std::filesystem::absolute(this->partition);
        this->settings.image = std::filesystem::absolute(this->settings.image);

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

        std::map<std::string_view, handler> file_handlers{};
        file_handlers["Open"] = [this](call& c) {
            const auto parent = this->files.find(c.arg(0));
            if (parent == this->files.end() || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto name = this->read_string(c.arg(2));
            const auto from = parent->second.directory ? parent->second.host : parent->second.host.parent_path();
            const auto host = resolve(*this, from, name);
            if (!host || !std::filesystem::exists(uefi::openable(*host)))
            {
                this->log.info("UEFI: %s asked to open %s, which is not on the system partition\n", c.caller().c_str(),
                               uefi::to_utf8(name).c_str());
                return (c.arg(3) & uefi::file::mode_create) != 0 ? uefi::write_protected : uefi::not_found;
            }
            if ((c.arg(3) & uefi::file::mode_write) != 0 && !std::filesystem::is_directory(uefi::openable(*host)))
            {
                this->log.info("UEFI: %s asked to open %s for writing; the system partition is read-only\n", c.caller().c_str(),
                               uefi::to_utf8(name).c_str());
                return uefi::write_protected;
            }

            this->log.info("UEFI: %s opened %s\n", c.caller().c_str(), uefi::to_utf8(name).c_str());
            this->write<uint64_t>(c.arg(1), this->open_guest_file(open_file{
                                                .host = *host, .directory = std::filesystem::is_directory(uefi::openable(*host))}));
            return uefi::success;
        };
        file_handlers["Close"] = [this](call& c) { return this->files.erase(c.arg(0)) != 0 ? uefi::success : uefi::invalid_parameter; };
        file_handlers["Delete"] = [this](call& c) {
            this->files.erase(c.arg(0));
            return warn_delete_failure;
        };
        file_handlers["Read"] = [this](call& c) {
            const auto entry = this->files.find(c.arg(0));
            if (entry == this->files.end() || c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            auto& state = entry->second;
            if (state.directory)
            {
                if (state.next_entry >= state.entries.size())
                {
                    this->write<uint64_t>(c.arg(1), 0);
                    return uefi::success;
                }
                const auto result = write_sized(*this, file_info(*this, state.entries[state.next_entry]), c.arg(1), c.arg(2));
                state.next_entry += result == uefi::success ? 1 : 0;
                return result;
            }

            std::ifstream stream(uefi::openable(state.host), std::ios::binary);
            if (!stream)
            {
                return uefi::device_error;
            }
            stream.seekg(0, std::ios::end);
            const auto size = static_cast<uint64_t>(stream.tellg());
            if (state.position > size)
            {
                return uefi::device_error;
            }

            const auto count = std::min(this->read<uint64_t>(c.arg(1)), size - state.position);
            std::vector<char> bytes(static_cast<size_t>(count));
            stream.seekg(static_cast<std::streamoff>(state.position));
            stream.read(bytes.data(), static_cast<std::streamsize>(bytes.size()));
            if (count != 0)
            {
                this->emu.write_memory(c.arg(2), bytes.data(), bytes.size());
            }
            state.position += count;
            this->write<uint64_t>(c.arg(1), count);
            return uefi::success;
        };
        file_handlers["Write"] = [this](call& c) {
            this->log.info("UEFI: %s tried to write a file; the system partition is read-only\n", c.caller().c_str());
            return uefi::write_protected;
        };
        file_handlers["GetPosition"] = [this](call& c) {
            const auto entry = this->files.find(c.arg(0));
            if (entry == this->files.end() || c.arg(1) == 0 || entry->second.directory)
            {
                return uefi::unsupported;
            }
            this->write<uint64_t>(c.arg(1), entry->second.position);
            return uefi::success;
        };
        file_handlers["SetPosition"] = [this](call& c) {
            const auto entry = this->files.find(c.arg(0));
            if (entry == this->files.end())
            {
                return uefi::invalid_parameter;
            }

            auto& state = entry->second;
            if (state.directory)
            {
                if (c.arg(1) != 0)
                {
                    return uefi::unsupported;
                }
                state.next_entry = 0;
                return uefi::success;
            }

            std::error_code error{};
            state.position = c.arg(1) == ~uint64_t{0} ? std::filesystem::file_size(uefi::openable(state.host), error) : c.arg(1);
            return uefi::success;
        };
        file_handlers["GetInfo"] = [this](call& c) {
            const auto entry = this->files.find(c.arg(0));
            if (entry == this->files.end() || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto kind = this->read<uefi::guid>(c.arg(1));
            if (kind == uefi::guids::file_info)
            {
                return write_sized(*this, file_info(*this, entry->second.host), c.arg(2), c.arg(3));
            }
            if (kind == uefi::guids::file_system_info)
            {
                constexpr std::u16string_view label{u"EFI"};
                std::vector<std::byte> info(uefi::file::system_info_volume_label + (label.size() + 1) * sizeof(char16_t));
                const auto put = [&](const uint64_t offset, const auto& value) {
                    std::memcpy(info.data() + offset, &value, sizeof(value));
                };
                put(uefi::file::system_info_size, static_cast<uint64_t>(info.size()));
                put(uefi::file::system_info_read_only, uint8_t{1});
                put(uefi::file::system_info_volume_size, uint64_t{0x6400000});
                put(uefi::file::system_info_free_space, uint64_t{0x2000000});
                put(uefi::file::system_info_block_size, uint32_t{0x200});
                std::memcpy(info.data() + uefi::file::system_info_volume_label, label.data(), label.size() * sizeof(char16_t));
                return write_sized(*this, info, c.arg(2), c.arg(3));
            }
            return uefi::unsupported;
        };
        file_handlers["SetInfo"] = [](call&) { return uefi::write_protected; };
        file_handlers["Flush"] = [](call&) { return uefi::success; };

        // Every open file has the same services; which file is meant is the first argument.
        this->file_services = this->allocate_firmware(uefi::file::names.size() * 8);
        this->fill_table(this->file_services, 0, "File", uefi::file::names, file_handlers);

        const auto file_system = this->allocate_firmware(uefi::file_system::size);
        this->write<uint64_t>(file_system, uefi::file_system::revision_value);
        const std::array<std::string_view, 1> volume_names{"OpenVolume"};
        std::map<std::string_view, handler> volume{};
        volume["OpenVolume"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->write<uint64_t>(c.arg(1), this->open_guest_file(open_file{.host = this->partition, .directory = true}));
            return uefi::success;
        };
        this->fill_table(file_system, uefi::file_system::open_volume, "SimpleFileSystem", volume_names, volume);

        this->boot_device = 0;
        this->install_protocol(this->boot_device, uefi::guids::device_path, device_path);
        this->install_protocol(this->boot_device, uefi::guids::simple_file_system, file_system);
        this->add_block_device(this->boot_device, uefi::virtual_disk::partition_start, this->disk->partition_sectors(), true);
        this->log.info("UEFI: the system partition is %s\n", this->partition.string().c_str());
    }
}
