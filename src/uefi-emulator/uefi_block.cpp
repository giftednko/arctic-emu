#include "uefi_internal.hpp"

#include <algorithm>

// The disk and its partition as the firmware's drivers offer them: by blocks and by bytes, each also in the form that tells an
// event of its end (UEFI 2.10, 13.7 to 13.10), and what the partition and the disk are.

namespace sogen
{
    namespace
    {
        constexpr auto sector_size = uefi::virtual_disk::sector_size;

        // A request of a program that wants to be told, the EFI_BLOCK_IO2_TOKEN and those like it.
        constexpr uint64_t token_event = 0x00;
        constexpr uint64_t token_status = 0x08;
    }

    uefi::status uefi_emulator::impl::complete_token(call& c, const uint64_t token, const uefi::status result)
    {
        // What is wrong with the request itself its caller learns at once, and no event is signaled.
        const auto of_the_device = result == uefi::success || result == uefi::device_error || result == uefi::volume_corrupted ||
                                   result == uefi::volume_full || result == uefi::out_of_resources;
        const auto event = token != 0 ? this->read<uint64_t>(token + token_event) : 0;
        if (event == 0 || !of_the_device)
        {
            return result;
        }
        this->write<uint64_t>(token + token_status, result);
        this->signal_event(event);
        c.deferred = true;
        this->run_notifications([this] { this->finish_service(uefi::success); });
        return uefi::success;
    }

    void uefi_emulator::impl::add_block_device(uint64_t& handle, const uint64_t first_sector, const uint64_t sectors,
                                               const bool is_partition)
    {
        const auto media = this->allocate_firmware(uefi::block_io::media_size);
        this->write<uint32_t>(media + uefi::block_io::media_id, uefi::block_io::the_media_id);
        this->write<uint8_t>(media + uefi::block_io::media_present, 1);
        this->write<uint8_t>(media + uefi::block_io::logical_partition, is_partition ? 1 : 0);
        this->write<uint32_t>(media + uefi::block_io::block_size, static_cast<uint32_t>(sector_size));
        this->write<uint64_t>(media + uefi::block_io::last_block, sectors - 1);
        this->write<uint32_t>(media + uefi::block_io::logical_blocks_per_physical_block, 1);

        const std::string whose = is_partition ? "the partition's " : "the disk's ";
        const auto add = [&](const uefi::guid& id, const std::string_view name, const uint64_t services, const uint64_t first_service,
                             const std::span<const std::string_view> names) {
            const auto size = first_service + names.size() * sizeof(uint64_t);
            const auto protocol = this->allocate_firmware(size);
            for (size_t i = 0; i < names.size(); ++i)
            {
                this->write<uint64_t>(protocol + first_service + i * 8, this->read<uint64_t>(services + i * 8));
            }
            this->watch_pointers(protocol, size, whose + std::string{name}, first_service, names);
            this->block_devices[protocol] = {.first_sector = first_sector, .sectors = sectors};
            this->install_protocol(handle, id, protocol);
            return protocol;
        };
        const auto blocks =
            add(uefi::guids::block_io, "BlockIo", this->block_services, uefi::block_io::first_service, uefi::block_io::names);
        this->write<uint64_t>(blocks, uefi::block_io::revision_value);
        this->write<uint64_t>(blocks + uefi::block_io::media, media);
        const auto bytes = add(uefi::guids::disk_io, "DiskIo", this->disk_services, uefi::disk_io::first_service, uefi::disk_io::names);
        this->write<uint64_t>(bytes, uefi::disk_io::revision_value);
        const auto told_blocks =
            add(uefi::guids::block_io2, "BlockIo2", this->block_services2, uefi::block_io2::first_service, uefi::block_io2::names);
        this->write<uint64_t>(told_blocks, media);
        const auto told_bytes =
            add(uefi::guids::disk_io2, "DiskIo2", this->disk_services2, uefi::disk_io2::first_service, uefi::disk_io2::names);
        this->write<uint64_t>(told_bytes, uefi::disk_io2::revision_value);
    }

    void uefi_emulator::impl::note_disk_write(const uint64_t whose, const uint64_t sector, const uint64_t count,
                                              const uint64_t first_of_device)
    {
        // What is there now: a file, or what a disk begins with.
        const auto on_disk = first_of_device + sector;
        const auto owners = this->disk->owners_of(on_disk, count);
        std::string there{};
        if (!owners.empty())
        {
            there = owners.front();
        }
        else if (on_disk < uefi::virtual_disk::partition_start)
        {
            there = on_disk == 0 ? "the boot record" : "the partition table";
        }

        uefi_observation seen{.what = uefi_observation::kind::disk_written,
                              .actor = this->describe_address(whose),
                              .target = first_of_device != 0 ? "the system partition" : "the disk",
                              .address = sector,
                              .size = count,
                              .value_location = std::move(there)};
        if (!this->observations.empty())
        {
            auto& last = this->observations.back();
            const auto image_of = [](const std::string_view place) { return place.substr(0, place.find('+')); };
            if (last.what == seen.what && last.target == seen.target && last.value_location == seen.value_location &&
                last.address + last.size == sector && image_of(last.actor) == image_of(seen.actor))
            {
                last.size += count;
                return;
            }
        }
        this->observe(std::move(seen));
    }

    // Bytes anywhere on a device, whole sectors or not.
    uefi::status uefi_emulator::impl::move_disk_data(const call& c, const disk_request& request)
    {
        const auto device = this->block_devices.find(c.arg(0));
        if (device == this->block_devices.end())
        {
            return uefi::invalid_parameter;
        }
        if (request.media != uefi::block_io::the_media_id)
        {
            return uefi::media_changed;
        }
        if (request.in_blocks && request.size % sector_size != 0)
        {
            return uefi::bad_buffer_size;
        }
        const auto unit = request.in_blocks ? sector_size : 1;
        const auto room = device->second.sectors * sector_size;
        if (request.start > room / unit || request.size > room - request.start * unit || (request.size != 0 && request.buffer == 0))
        {
            return uefi::invalid_parameter;
        }
        if (request.size == 0)
        {
            return uefi::success;
        }

        const auto offset = request.start * unit;
        const auto first = offset / sector_size;
        const auto count = (offset + request.size - 1) / sector_size - first + 1;
        const auto within = static_cast<size_t>(offset % sector_size);
        const auto on_disk = device->second.first_sector + first;
        std::vector<std::byte> data(static_cast<size_t>(count * sector_size));
        const auto is_whole = data.size() == request.size;
        if (!(request.writes && is_whole) && !this->disk->read(on_disk, data))
        {
            this->note_unreadable_file();
            return uefi::device_error;
        }
        if (request.writes)
        {
            this->emu.read_memory(request.buffer, data.data() + within, static_cast<size_t>(request.size));
            this->note_disk_write(c.return_address, first, count, device->second.first_sector);
            this->disk->write(on_disk, data);
            return uefi::success;
        }
        this->write_memory(request.buffer, data.data() + within, static_cast<size_t>(request.size));

        // A program with a file system of its own reads the disk and no file: which file it is the disk knows.
        for (const auto file : this->disk->owners_of(on_disk, count))
        {
            if (file != this->last_owner_read)
            {
                this->last_owner_read = file;
                this->log.print(color::dark_gray, "UEFI: %s read sectors of %s\n", c.caller().c_str(), this->last_owner_read.c_str());
            }
        }
        return uefi::success;
    }

    void uefi_emulator::impl::build_disk_services()
    {
        const auto done = [](call&) { return uefi::success; };
        const auto fill = [this](const std::string_view name, const std::span<const std::string_view> names,
                                 const std::map<std::string_view, handler>& handlers) {
            const auto services = this->allocate_firmware(names.size() * sizeof(uint64_t));
            this->fill_table(services, 0, name, names, handlers);
            return services;
        };

        // (This, MediaId, Lba or Offset, BufferSize, Buffer), and with a token in front of the size.
        const auto plain = [this](const bool in_blocks, const bool writes) {
            return [this, in_blocks, writes](call& c) {
                return this->move_disk_data(c, {.media = c.arg<uint32_t>(1),
                                                .start = c.arg(2),
                                                .size = c.arg(3),
                                                .buffer = c.arg(4),
                                                .in_blocks = in_blocks,
                                                .writes = writes});
            };
        };
        const auto told = [this](const bool in_blocks, const bool writes) {
            return [this, in_blocks, writes](call& c) {
                const auto result = this->move_disk_data(c, {.media = c.arg<uint32_t>(1),
                                                             .start = c.arg(2),
                                                             .size = c.arg(4),
                                                             .buffer = c.arg(5),
                                                             .in_blocks = in_blocks,
                                                             .writes = writes});
                return this->complete_token(c, c.arg(3), result);
            };
        };
        const auto flush = [this](call& c) { return this->complete_token(c, c.arg(1), uefi::success); };

        this->block_services =
            fill("BlockIo", uefi::block_io::names,
                 {{"Reset", done}, {"ReadBlocks", plain(true, false)}, {"WriteBlocks", plain(true, true)}, {"FlushBlocks", done}});
        this->disk_services = fill("DiskIo", uefi::disk_io::names, {{"ReadDisk", plain(false, false)}, {"WriteDisk", plain(false, true)}});
        this->block_services2 =
            fill("BlockIo2", uefi::block_io2::names,
                 {{"Reset", done}, {"ReadBlocksEx", told(true, false)}, {"WriteBlocksEx", told(true, true)}, {"FlushBlocksEx", flush}});
        // Every request is over when its service returns: there is none to cancel.
        this->disk_services2 =
            fill("DiskIo2", uefi::disk_io2::names,
                 {{"Cancel", done}, {"ReadDiskEx", told(false, false)}, {"WriteDiskEx", told(false, true)}, {"FlushDiskEx", flush}});
    }

    // The partition information protocol (UEFI 2.10, 13.18): the partition's entry in the table of the disk.
    void uefi_emulator::impl::describe_partition()
    {
        namespace info = uefi::partition_info;
        constexpr uint64_t header_sector = 1;
        constexpr size_t entries_field = 72;
        std::vector<std::byte> sector(sector_size);
        uint64_t entries{};
        if (!this->disk->read(header_sector, sector))
        {
            return;
        }
        std::memcpy(&entries, sector.data() + entries_field, sizeof(entries));
        if (!this->disk->read(entries, sector))
        {
            return;
        }
        uefi::guid type{};
        std::memcpy(&type, sector.data(), sizeof(type));

        const auto protocol = this->allocate_firmware(info::size);
        this->write<uint32_t>(protocol + info::revision, info::revision_value);
        this->write<uint32_t>(protocol + info::type, info::type_gpt);
        this->write<uint8_t>(protocol + info::system, type == uefi::guids::system_partition_type ? 1 : 0);
        this->write_memory(protocol + info::entry, sector.data(), info::entry_size);
        this->install_protocol(this->boot_device, uefi::guids::partition_info, protocol);
    }

    // The disk information protocol (UEFI Platform Initialization, volume 5, 9.2): what the disk answers when it is asked what
    // it is, and the port of the controller it is on.
    void uefi_emulator::impl::describe_disk(uint64_t& handle)
    {
        std::map<std::string_view, handler> handlers{};
        handlers["Inquiry"] = [](call&) { return uefi::not_found; };
        handlers["SenseData"] = [](call&) { return uefi::not_found; };
        handlers["Identify"] = [this](call& c) {
            const auto words = this->identify_disk();
            const auto room = c.arg(2) != 0 ? this->read<uint32_t>(c.arg(2)) : 0;
            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->write<uint32_t>(c.arg(2), sizeof(words));
            if (room < sizeof(words))
            {
                return uefi::buffer_too_small;
            }
            this->write(c.arg(1), words);
            return uefi::success;
        };
        handlers["WhichIde"] = [this](call& c) {
            constexpr uint32_t no_port_multiplier = 0xFFFF;
            if (c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }
            this->write<uint32_t>(c.arg(1), 0);
            this->write<uint32_t>(c.arg(2), no_port_multiplier);
            return uefi::success;
        };
        constexpr std::array<std::string_view, 4> names{"Inquiry", "Identify", "SenseData", "WhichIde"};
        const auto protocol = this->allocate_firmware(sizeof(uefi::guid) + names.size() * sizeof(uint64_t));
        this->write(protocol, uefi::guids::disk_info_ahci);
        this->fill_table(protocol, sizeof(uefi::guid), "DiskInfo", names, handlers);
        this->install_protocol(handle, uefi::guids::disk_info, protocol);
    }
}
