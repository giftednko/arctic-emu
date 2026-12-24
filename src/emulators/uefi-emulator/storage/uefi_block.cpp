#include "uefi_ata_disk.hpp"
#include "uefi_cd_drive.hpp"
#include "../state/uefi_fingerprint.hpp"
#include "../uefi_internal.hpp"
#include "uefi_storage.hpp"

#include <algorithm>
#include <cinttypes>

// The disk and its partition as the firmware's drivers offer them: by blocks and by bytes, each also in the form that
// tells an event of its end (UEFI 2.10, 13.7 to 13.10), and what the partition and the disk are.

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
        const auto of_the_device = result == uefi::success || result == uefi::device_error
            || result == uefi::volume_corrupted || result == uefi::volume_full || result == uefi::out_of_resources;

        const auto event = token != 0 ? this->read<uint64_t>(token + token_event) : 0;

        if (event == 0 || !of_the_device)
        {
            return result;
        }

        this->write<uint64_t>(token + token_status, result);
        this->signal_event(event);
        c.deferred = true;
        this->run_notifications({answer{uefi::success}});

        return uefi::success;
    }

    // --[ The disks of the machine
    // ]--------------------------------------------------------------------------------------

    uefi::virtual_disk* uefi_emulator::impl::disk_on(const size_t port) const
    {
        if (port == 0)
        {
            return this->disk.get();
        }

        return port <= this->more_disks.size() ? this->more_disks[port - 1].get() : nullptr;
    }

    std::string uefi_emulator::impl::name_of_disk(const size_t port) const
    {
        const std::string kind = this->disk_on(port)->is_cd() ? "the CD" : "the disk";
        return port == 0 ? kind : kind + " on port " + std::to_string(port);
    }

    uint64_t uefi_emulator::impl::fingerprint_of_disks() const
    {
        const auto own = this->disk->fingerprint();

        if (this->more_disks.empty())
        {
            return own;
        }

        uefi::fingerprint all{};
        all.add(own);

        for (const auto& other : this->more_disks)
        {
            all.add(other->fingerprint());
        }

        return all.value();
    }

    void uefi_emulator::impl::make_disks()
    {
        using medium = uefi::virtual_disk::medium;

        constexpr uefi::guid partition_id{0x6A1B3C2D, 0x4E5F, 0x4A6B, {0x8C, 0x7D, 0x9E, 0x0F, 0x1A, 0x2B, 0x3C, 0x4D}};

        const auto kind_of = [](const bool is_cd) {
            return is_cd ? medium::cd : medium::disk;
        };

        const auto& image = this->settings.disk_image;

        this->disk = image.empty() ? std::make_unique<uefi::virtual_disk>(
                                         this->partition,
                                         partition_id,
                                         this->settings.data_partition,
                                         this->settings.disk_free_megabytes,
                                         this->settings.ntfs
                                     )
                                   : std::make_unique<uefi::virtual_disk>(image, kind_of(this->settings.disk_is_cd));

        if (this->disk->partitions().empty())
        {
            throw std::runtime_error(
                this->settings.disk_is_cd ? "The CD in " + utf8_path_string(image)
                        + " starts no machine like this one: it has no boot catalog with an image for it"
                                          : "The disk in " + utf8_path_string(image)
                        + " has no partition: neither a partition table nor the boot catalog of a CD says where one is"
            );
        }

        constexpr uint64_t sectors_of_a_megabyte = 0x100000 / sector_size;

        for (const auto& drive : this->settings.drives)
        {
            this->more_disks.push_back(
                drive.image.empty() ? std::make_unique<uefi::virtual_disk>(drive.megabytes * sectors_of_a_megabyte)
                                    : std::make_unique<uefi::virtual_disk>(drive.image, kind_of(drive.is_cd))
            );
        }
    }

    // --[ The disks as devices of the firmware
    // ]--------------------------------------------------------------------------

    namespace
    {
        // The protocols that lead to blocks: what each is called, where its services are that the firmware keeps for
        // all of its kind, and where they stand in it.
        struct block_protocol
        {
            std::string_view name{};
            uint64_t uefi_emulator::impl::* services{};
            uint64_t first_service{};
            std::span<const std::string_view> names{};
        };

        constexpr uint8_t of_blocks = 0;
        constexpr uint8_t of_bytes = 1;
        constexpr uint8_t of_told_blocks = 2;
        constexpr uint8_t of_told_bytes = 3;

        constexpr std::array<block_protocol, 4> block_protocols{
            {
                {"BlockIo", &uefi_emulator::impl::block_services, uefi::block_io::first_service, uefi::block_io::names},
                {"DiskIo", &uefi_emulator::impl::disk_services, uefi::disk_io::first_service, uefi::disk_io::names},
                {
                    "BlockIo2",
                    &uefi_emulator::impl::block_services2,
                    uefi::block_io2::first_service,
                    uefi::block_io2::names,
                },
                {"DiskIo2", &uefi_emulator::impl::disk_services2, uefi::disk_io2::first_service, uefi::disk_io2::names},
            },
        };
    }

    void uefi_emulator::impl::watch_block_device(const uint64_t protocol, const block_device& device)
    {
        const auto is_partition = device.first_sector != 0;

        const auto whose = (is_partition ? "the partition's " : this->name_of_disk(device.port) + "'s ")
            + (is_partition && device.port != 0 ? "(on " + this->name_of_disk(device.port) + ") " : "");

        const auto& kind = block_protocols.at(device.service);

        this->watch_pointers(
            protocol,
            kind.first_service + kind.names.size() * sizeof(uint64_t),
            whose + std::string{kind.name},
            kind.first_service,
            kind.names
        );
    }

    void uefi_emulator::impl::add_block_device(uint64_t& handle, const block_device& device, const bool is_partition)
    {
        const auto& own_disk = *this->disk_on(device.port);
        const auto media = this->allocate_firmware(uefi::block_io::media_size);

        this->write<uint32_t>(media + uefi::block_io::media_id, uefi::block_io::the_media_id);
        this->write<uint8_t>(media + uefi::block_io::removable_media, own_disk.is_cd() ? 1 : 0);
        this->write<uint8_t>(media + uefi::block_io::media_present, 1);
        this->write<uint8_t>(media + uefi::block_io::logical_partition, is_partition ? 1 : 0);
        this->write<uint8_t>(media + uefi::block_io::read_only, own_disk.is_cd() ? 1 : 0);
        this->write<uint32_t>(media + uefi::block_io::block_size, own_disk.block_size());

        this->write<uint64_t>(
            media + uefi::block_io::last_block, device.sectors * sector_size / own_disk.block_size() - 1
        );

        this->write<uint32_t>(media + uefi::block_io::logical_blocks_per_physical_block, 1);

        const auto add = [&](const uefi::guid& id, const uint8_t service) {
            const auto& kind = block_protocols.at(service);
            const auto size = kind.first_service + kind.names.size() * sizeof(uint64_t);
            const auto protocol = this->allocate_firmware(size);
            const auto services = this->*kind.services;

            for (size_t i = 0; i < kind.names.size(); ++i)
            {
                this->write<uint64_t>(protocol + kind.first_service + i * 8, this->read<uint64_t>(services + i * 8));
            }

            auto& own = this->block_devices[protocol] = device;
            own.service = service;
            this->watch_block_device(protocol, own);
            this->install_protocol(handle, id, protocol);

            return protocol;
        };

        const auto blocks = add(uefi::guids::block_io, of_blocks);
        this->write<uint64_t>(blocks, uefi::block_io::revision_value);
        this->write<uint64_t>(blocks + uefi::block_io::media, media);

        const auto bytes = add(uefi::guids::disk_io, of_bytes);
        this->write<uint64_t>(bytes, uefi::disk_io::revision_value);

        const auto told_blocks = add(uefi::guids::block_io2, of_told_blocks);
        this->write<uint64_t>(told_blocks, media);

        const auto told_bytes = add(uefi::guids::disk_io2, of_told_bytes);
        this->write<uint64_t>(told_bytes, uefi::disk_io2::revision_value);
    }

    void uefi_emulator::impl::note_disk_write(
        const uint64_t whose,
        const block_device& device,
        const uint64_t sector,
        const uint64_t count
    )
    {
        // What is there now: a file, or what a disk begins with.
        const auto& own_disk = *this->disk_on(device.port);
        const auto on_disk = device.first_sector + sector;
        const auto owners = own_disk.owners_of(on_disk, count);
        const auto& partitions = own_disk.partitions();
        std::string there{};

        if (!owners.empty())
        {
            there = owners.front();
        }
        else if (
            !partitions.empty()
            && on_disk < std::ranges::min(partitions, {}, &uefi::partition::first_sector).first_sector
        )
        {
            there = on_disk == 0 ? "the boot record" : "the partition table";
        }

        const auto of_partition = device.first_sector != 0;

        auto target = of_partition && device.port == 0
            ? "the system partition"
            : (of_partition ? "a partition of " : "") + this->name_of_disk(device.port);

        uefi_observation seen{
            .what = uefi_observation::kind::disk_written,
            .actor = this->describe_address(whose),
            .target = std::move(target),
            .address = sector,
            .size = count,
            .value_location = std::move(there),
        };

        if (!this->observations.empty())
        {
            auto& last = this->observations.back();

            const auto image_of = [](const std::string_view place) {
                return place.substr(0, place.find('+'));
            };

            if (last.what == seen.what && last.target == seen.target && last.value_location == seen.value_location
                && last.address + last.size == sector && image_of(last.actor) == image_of(seen.actor))
            {
                last.size += count;
                return;
            }
        }

        this->observe(std::move(seen));
    }

    bool uefi_emulator::impl::note_unreadable_file(const uefi::virtual_disk& read_from)
    {
        if (read_from.unreadable().empty())
        {
            return false;
        }

        if (this->unreadable_files.insert(read_from.unreadable()).second)
        {
            this->log.warn(
                "UEFI: the disk cannot read %s on the host: the sectors of that file are an error of the disk\n",
                utf8_path_string(read_from.unreadable()).c_str()
            );
        }

        return true;
    }

    void uefi_emulator::impl::note_disk_use(const block_device& sectors, const bool writes)
    {
        const auto port = sectors.port;
        const auto first = sectors.first_sector;
        const auto count = sectors.sectors;
        const auto address = this->emu.read_instruction_pointer();

        if (!writes)
        {
            for (const auto file : this->disk_on(port)->owners_of(first, count))
            {
                if (file != this->last_owner_read)
                {
                    this->last_owner_read = file;

                    this->log.print(
                        color::dark_gray,
                        "UEFI: %s read sectors of %s\n",
                        this->describe_address(address).c_str(),
                        this->last_owner_read.c_str()
                    );
                }
            }

            return;
        }

        if (!this->exited_boot_services)
        {
            this->note_disk_write(address, {.port = port}, first, count);
            return;
        }

        // The first writes are logged each, and then every time their number doubles.
        constexpr uint64_t logged_each = 8;
        const auto number = ++this->disk_writes;

        if (number <= logged_each || (number & (number - 1)) == 0)
        {
            this->log.print(
                color::dark_gray,
                "UEFI: %s wrote %" PRIu64 " sector%s of %s from sector %" PRIu64 " on%s\n",
                this->describe_address(address).c_str(),
                count,
                count == 1 ? "" : "s",
                this->name_of_disk(port).c_str(),
                first,
                number > logged_each ? (", the " + std::to_string(number) + "th write").c_str() : ""
            );
        }
    }

    void uefi_emulator::impl::add_storage_controller()
    {
        if (this->settings.drives.size() >= uefi::ahci::ports)
        {
            throw std::runtime_error(
                "The SATA controller has " + std::to_string(uefi::ahci::ports)
                + " ports, the first of which is for the disk the machine starts from"
            );
        }

        auto device = std::make_unique<storage_controller>(
            this->connect_pci_device(storage_controller::pci_device, storage_controller::pci_function)
        );

        const auto attach = [&](const size_t port, const bool is_cd) {
            disk_notes notes{
                .uses = [this, port](
                            const uint64_t first, const uint64_t count, const bool writes
                        ) { this->note_disk_use({.port = port, .first_sector = first, .sectors = count}, writes); },
                .cannot_read = [this, port] { this->note_unreadable_file(*this->disk_on(port)); },
                .lacks =
                    [this, port](const uint8_t code) {
                        if (this->unknown_disk_commands.emplace(port, code).second)
                        {
                            this->log.print(
                                color::dark_gray,
                                "UEFI: %s was given the command 0x%02X, which it does not have\n",
                                this->name_of_disk(port).c_str(),
                                code
                            );
                        }
                    },
            };

            const auto disk = [this, port] {
                return this->disk_on(port);
            };

            const auto serial_number = "ARCTIC0000000000000" + std::to_string(port + 1);

            if (is_cd)
            {
                device->attach(port, std::make_unique<cd_drive>(disk, serial_number, std::move(notes)));
            }
            else
            {
                device->attach(port, std::make_unique<ata_disk>(disk, serial_number, std::move(notes)));
            }
        };

        attach(0, this->settings.disk_is_cd);

        for (size_t i = 0; i < this->settings.drives.size(); ++i)
        {
            attach(i + 1, this->settings.drives[i].is_cd);
        }

        this->storage = device.get();
        this->add_device(std::move(device));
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

        auto& own_disk = *this->disk_on(device->second.port);

        if (request.writes && own_disk.is_cd())
        {
            return uefi::write_protected;
        }

        if (request.in_blocks && request.size % own_disk.block_size() != 0)
        {
            return uefi::bad_buffer_size;
        }

        const uint64_t unit = request.in_blocks ? own_disk.block_size() : 1;
        const auto room = device->second.sectors * sector_size;

        if (request.start > room / unit || request.size > room - request.start * unit || request.size > this->ram_top
            || (request.size != 0 && request.buffer == 0))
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

        if (!(request.writes && is_whole) && !own_disk.read(on_disk, data))
        {
            this->note_unreadable_file(own_disk);
            return uefi::device_error;
        }

        if (request.writes)
        {
            this->read_memory(request.buffer, data.data() + within, static_cast<size_t>(request.size));
            this->note_disk_write(c.return_address, device->second, first, count);
            own_disk.write(on_disk, data);

            return uefi::success;
        }

        this->write_memory(request.buffer, data.data() + within, static_cast<size_t>(request.size));

        // A program with a file system of its own reads the disk and no file: which file it is the disk knows.
        for (const auto file : own_disk.owners_of(on_disk, count))
        {
            if (file != this->last_owner_read)
            {
                this->last_owner_read = file;

                this->log.print(
                    color::dark_gray, "UEFI: %s read sectors of %s\n", c.caller().c_str(), this->last_owner_read.c_str()
                );
            }
        }

        return uefi::success;
    }

    void uefi_emulator::impl::build_disk_services()
    {
        const auto done = [](call&) {
            return uefi::success;
        };

        const auto fill = [this](
                              const std::string_view name,
                              const std::span<const std::string_view> names,
                              const std::map<std::string_view, handler>& handlers
                          ) {
            const auto services = this->allocate_firmware(names.size() * sizeof(uint64_t));
            this->fill_table(services, 0, name, names, handlers);

            return services;
        };

        // (This, MediaId, Lba or Offset, BufferSize, Buffer), and with a token in front of the size.
        const auto plain = [this](const bool in_blocks, const bool writes) {
            return [this, in_blocks, writes](call& c) {
                return this->move_disk_data(
                    c,
                    {
                        .media = c.arg<uint32_t>(1),
                        .start = c.arg(2),
                        .size = c.arg(3),
                        .buffer = c.arg(4),
                        .in_blocks = in_blocks,
                        .writes = writes,
                    }
                );
            };
        };

        const auto told = [this](const bool in_blocks, const bool writes) {
            return [this, in_blocks, writes](call& c) {
                const auto result = this->move_disk_data(
                    c,
                    {
                        .media = c.arg<uint32_t>(1),
                        .start = c.arg(2),
                        .size = c.arg(4),
                        .buffer = c.arg(5),
                        .in_blocks = in_blocks,
                        .writes = writes,
                    }
                );

                return this->complete_token(c, c.arg(3), result);
            };
        };

        const auto flush = [this](call& c) {
            return this->complete_token(c, c.arg(1), uefi::success);
        };

        this->block_services = fill(
            "BlockIo",
            uefi::block_io::names,
            {
                {"Reset", done},
                {"ReadBlocks", plain(true, false)},
                {"WriteBlocks", plain(true, true)},
                {"FlushBlocks", done},
            }
        );

        this->disk_services = fill(
            "DiskIo", uefi::disk_io::names, {{"ReadDisk", plain(false, false)}, {"WriteDisk", plain(false, true)}}
        );

        this->block_services2 = fill(
            "BlockIo2",
            uefi::block_io2::names,
            {
                {"Reset", done},
                {"ReadBlocksEx", told(true, false)},
                {"WriteBlocksEx", told(true, true)},
                {"FlushBlocksEx", flush},
            }
        );

        // Every request is over when its service returns: there is none to cancel.
        this->disk_services2 = fill(
            "DiskIo2",
            uefi::disk_io2::names,
            {
                {"Cancel", done},
                {"ReadDiskEx", told(false, false)},
                {"WriteDiskEx", told(false, true)},
                {"FlushDiskEx", flush},
            }
        );
    }

    // The partition information protocol (UEFI 2.10, 13.18): the partition's entry in the table of the disk.
    void uefi_emulator::impl::describe_partition(uint64_t& handle, const uefi::partition& described)
    {
        namespace info = uefi::partition_info;
        using table = uefi::partition::table;

        const auto protocol = this->allocate_firmware(info::size);
        this->write<uint32_t>(protocol + info::revision, info::revision_value);
        this->write<uint8_t>(protocol + info::system, described.is_system() ? 1 : 0);

        // The catalog of a CD is none of the tables the protocol knows.
        if (described.kind == table::cd)
        {
            this->write<uint32_t>(protocol + info::type, info::type_other);
        }
        else
        {
            this->write<uint32_t>(
                protocol + info::type, described.kind == table::gpt ? info::type_gpt : info::type_mbr
            );

            this->write_memory(
                protocol + info::entry,
                described.entry.data(),
                std::min<size_t>(described.entry.size(), static_cast<size_t>(info::entry_size))
            );
        }

        this->install_protocol(handle, uefi::guids::partition_info, protocol);
    }

    // The disk information protocol (UEFI Platform Initialization, volume 5, 9.2): what the disk answers when it is
    // asked what it is, and the port of the controller it is on.
    void uefi_emulator::impl::describe_disk(uint64_t& handle, const size_t port)
    {
        std::map<std::string_view, handler> handlers{};

        handlers["Inquiry"] = [](call&) {
            return uefi::not_found;
        };

        handlers["SenseData"] = [](call&) {
            return uefi::not_found;
        };

        handlers["Identify"] = [this, port](call& c) {
            const auto words = this->storage->drive(port)->identity();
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

        handlers["WhichIde"] = [this, port](call& c) {
            constexpr uint32_t no_port_multiplier = 0xFFFF;

            if (c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint32_t>(c.arg(1), static_cast<uint32_t>(port));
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
