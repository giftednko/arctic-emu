#include "kernel_internal.hpp"

#include "driver_device.hpp"
#include "../hardware/hardware_profile.hpp"
#include "system_population.hpp"

// FILE_OBJECTs as the I/O manager and a file system leave them for drivers (Windows 11 24H2). A handle to a file of the
// emulator stands for one, with what hangs off it: the device of its volume, the device of the file system mounted
// there and the VPB between them, what the file system keeps for the file (an FSRTL_ADVANCED_FCB_HEADER, shared by the
// opens of the file) and the file's SECTION_OBJECT_POINTERS. The drivers of those devices are played by the kernel,
// each in the module the driver of Windows is in; the file system answers reads and queries, the others no request.
namespace sogen
{
    namespace
    {
        using kernel::ntstatus;
        using file_layout = kernel::file_object_layout;
        using device_layout = kernel::device_object_layout;

        constexpr ntstatus status_info_length_mismatch = static_cast<ntstatus>(0xC0000004);
        constexpr ntstatus status_buffer_overflow = static_cast<ntstatus>(0x80000005);
        constexpr ntstatus status_file_is_a_directory = static_cast<ntstatus>(0xC00000BA);
        constexpr ntstatus status_volume_dismounted = static_cast<ntstatus>(0xC000026E);

        constexpr uint16_t io_type_vpb = 10;
        constexpr uint16_t vpb_mounted = 0x1;

        constexpr std::u16string_view file_system_driver = u"\\FileSystem\\Ntfs";

        // DRIVER_OBJECT.Flags of a driver that has started and takes no devices from the plug and play manager.
        constexpr uint32_t drvo_legacy_driver = 0x2;
        constexpr uint32_t drvo_initialized = 0x10;

        constexpr uint32_t file_device_disk = 0x7;
        constexpr uint32_t file_device_disk_file_system = 0x8;
        constexpr uint32_t file_device_named_pipe = 0x11;
        constexpr uint32_t file_device_network = 0x12;
        constexpr uint32_t file_device_unknown = 0x22;
        constexpr uint32_t file_device_ksec = 0x39;
        constexpr uint32_t file_device_console = 0x50;
        constexpr uint32_t file_device_allow_appcontainer_traversal = 0x20000;

        constexpr uint32_t do_direct_io = 0x10;
        constexpr uint32_t do_device_has_name = 0x40;
        constexpr uint32_t do_system_boot_partition = 0x100;
        constexpr uint32_t do_bus_enumerated_device = 0x1000;
        constexpr uint32_t do_power_pagable = 0x2000;
        constexpr uint32_t do_supports_transactions = 0x40000;

        // FILE_OBJECT.Flags
        constexpr uint32_t fo_synchronous_io = 0x2;
        constexpr uint32_t fo_alertable_io = 0x4;
        constexpr uint32_t fo_no_intermediate_buffering = 0x8;
        constexpr uint32_t fo_write_through = 0x10;
        constexpr uint32_t fo_sequential_only = 0x20;
        constexpr uint32_t fo_cache_supported = 0x40;
        constexpr uint32_t fo_direct_device_open = 0x800;
        constexpr uint32_t fo_cleanup_complete = 0x4000;
        constexpr uint32_t fo_opened_case_sensitive = 0x20000;
        constexpr uint32_t fo_handle_created = 0x40000;
        constexpr uint32_t fo_random_access = 0x100000;
        constexpr uint32_t fo_volume_open = 0x400000;

        // The options and the attributes of an open (NtCreateFile).
        constexpr uint32_t file_write_through = 0x2;
        constexpr uint32_t file_sequential_only = 0x4;
        constexpr uint32_t file_no_intermediate_buffering = 0x8;
        constexpr uint32_t file_synchronous_io_alert = 0x10;
        constexpr uint32_t file_synchronous_io_nonalert = 0x20;
        constexpr uint32_t file_non_directory_file = 0x40;
        constexpr uint32_t file_random_access = 0x800;

        constexpr uint32_t obj_case_insensitive = 0x40;

        constexpr uint32_t file_read_data = 0x1;
        constexpr uint32_t file_write_data = 0x2;
        constexpr uint32_t file_append_data = 0x4;
        constexpr uint32_t file_execute = 0x20;

        constexpr uint32_t delete_access = 0x10000;
        constexpr uint32_t synchronize = 0x100000;
        constexpr uint32_t maximum_allowed = 0x2000000;

        constexpr uint32_t generic_all = 0x10000000;
        constexpr uint32_t generic_execute = 0x20000000;
        constexpr uint32_t generic_write = 0x40000000;
        constexpr uint32_t generic_read = 0x80000000;

        constexpr uint32_t file_share_read = 0x1;
        constexpr uint32_t file_share_write = 0x2;
        constexpr uint32_t file_share_delete = 0x4;

        // What NTFS calls the stream of a file's data and the one of a directory's index.
        constexpr uint16_t ntfs_data_stream = 0x0705;
        constexpr uint16_t ntfs_index_stream = 0x0703;
        constexpr uint8_t fsrtl_flag_advanced_header = 0x40;
        constexpr uint8_t fsrtl_flag2_supports_filter_contexts = 0x02;
        constexpr uint8_t fcb_header_version = 4;
        constexpr uint64_t eresource_size = 0x68;
        constexpr uint64_t fast_mutex_size = 0x38;
        constexpr uint64_t fast_mutex_event = 0x18;
        constexpr uint64_t cluster_size = 0x1000;

        // What a file system keeps for one open of a file (FsContext2); nothing of it is known to drivers.
        constexpr size_t open_context_size = 0x40;

        // CONTROL_AREA.u.Flags
        constexpr uint32_t section_is_image = 0x20;
        constexpr uint32_t section_is_file = 0x80;
        constexpr uint32_t sec_image = 0x1000000;

        constexpr uint8_t notification_event = 0;
        constexpr uint8_t synchronization_event = 1;

        void write_list_head(driver_manager::impl& k, const uint64_t head)
        {
            k.write<uint64_t>(head, head);
            k.write<uint64_t>(head + 8, head);
        }

        void write_event(driver_manager::impl& k, const uint64_t event, const uint8_t type)
        {
            using header = kernel::dispatcher_header_layout;

            k.write<uint8_t>(event + header::type, type);
            k.write<uint8_t>(event + 2, 6);
            k.write<int32_t>(event + header::signal_state, 0);

            write_list_head(k, event + header::wait_list_head);
        }

        // What IopParseDevice makes of the options of an open, and what follows it: a file that is not opened without
        // buffering can be cached, and the open got its handle.
        uint32_t open_flags(const uint32_t options, const uint32_t attributes, const bool cached)
        {
            uint32_t flags = fo_handle_created;

            if ((options & (file_synchronous_io_alert | file_synchronous_io_nonalert)) != 0)
            {
                flags |= fo_synchronous_io;
            }

            if ((options & file_synchronous_io_alert) != 0)
            {
                flags |= fo_alertable_io;
            }

            if ((options & file_no_intermediate_buffering) != 0)
            {
                flags |= fo_no_intermediate_buffering;
            }
            else if (cached)
            {
                flags |= fo_cache_supported;
            }

            if ((options & file_write_through) != 0)
            {
                flags |= fo_write_through;
            }

            if ((options & file_sequential_only) != 0)
            {
                flags |= fo_sequential_only;
            }

            if ((options & file_random_access) != 0)
            {
                flags |= fo_random_access;
            }

            if ((attributes & obj_case_insensitive) == 0)
            {
                flags |= fo_opened_case_sensitive;
            }

            return flags;
        }

        // IoSetShareAccess: what the open may do to the file's data, and what it lets others do meanwhile. The sharing
        // counts only for an open that reads, writes or deletes.
        void write_access(driver_manager::impl& k, const uint64_t object, const uint32_t access, const uint32_t share)
        {
            const auto reads = (access
                                & (file_read_data | file_execute | generic_read | generic_execute | generic_all
                                   | maximum_allowed))
                != 0;

            const auto writes = (access
                                 & (file_write_data | file_append_data | generic_write | generic_all | maximum_allowed))
                != 0;

            const auto deletes = (access & (delete_access | generic_all | maximum_allowed)) != 0;
            const auto counted = reads || writes || deletes;

            k.write<uint8_t>(object + file_layout::read_access, reads ? 1 : 0);
            k.write<uint8_t>(object + file_layout::write_access, writes ? 1 : 0);
            k.write<uint8_t>(object + file_layout::delete_access, deletes ? 1 : 0);
            k.write<uint8_t>(object + file_layout::shared_read, counted && (share & file_share_read) != 0 ? 1 : 0);
            k.write<uint8_t>(object + file_layout::shared_write, counted && (share & file_share_write) != 0 ? 1 : 0);
            k.write<uint8_t>(object + file_layout::shared_delete, counted && (share & file_share_delete) != 0 ? 1 : 0);
        }

        // The name a file object has: the path from the root of the volume, as it was asked for.
        std::u16string volume_relative_name(const std::u16string& name)
        {
            const auto colon = name.find(u':');

            auto relative = colon == std::u16string::npos ? windows_path{name}.without_drive().u16string()
                                                          : name.substr(colon + 1);

            std::ranges::replace(relative, u'/', u'\\');

            if (relative.empty() || relative.front() != u'\\')
            {
                relative.insert(relative.begin(), u'\\');
            }

            return relative;
        }

        // A UNICODE_STRING and its text behind it in one block of pool, as the kernel hands a name out.
        uint64_t make_name_block(driver_manager::impl& k, const std::u16string_view text)
        {
            using string = kernel::unicode_string_layout;

            const auto bytes = text.size() * sizeof(char16_t);
            const auto block = k.allocate(string::size + bytes + sizeof(char16_t));

            k.win_emu.memory.write_memory(block + string::size, text.data(), bytes);
            k.write<uint16_t>(block + string::length, static_cast<uint16_t>(bytes));
            k.write<uint16_t>(block + string::maximum_length, static_cast<uint16_t>(bytes + sizeof(char16_t)));
            k.write<uint64_t>(block + string::buffer, block + string::size);

            return block;
        }

        handle handle_of(const uint64_t bits)
        {
            handle value{};
            value.bits = bits;

            return value;
        }

        uint64_t pointer_count_of(const uint64_t object)
        {
            return object - kernel::object_header_layout::size + kernel::object_header_layout::pointer_count;
        }

        driver_manager::impl::stream_record& stream_of(
            driver_manager::impl& k,
            const std::u16string& key,
            const bool directory
        )
        {
            auto& stream = k.streams[key];

            if (stream.context)
            {
                return stream;
            }

            using header = kernel::fcb_header_layout;

            const auto support = header::size;
            const auto resource = support + sizeof(uint64_t);
            const auto paging_resource = resource + eresource_size;
            const auto mutex = paging_resource + eresource_size;
            const auto total = mutex + fast_mutex_size;

            const auto block = k.allocate(static_cast<size_t>(total));
            k.write<uint16_t>(block + header::node_type_code, directory ? ntfs_index_stream : ntfs_data_stream);
            k.write<uint16_t>(block + header::node_byte_size, static_cast<uint16_t>(total));
            k.write<uint8_t>(block + header::flags, fsrtl_flag_advanced_header);
            k.write<uint8_t>(block + header::flags2, fsrtl_flag2_supports_filter_contexts);
            k.write<uint8_t>(block + header::version, static_cast<uint8_t>(fcb_header_version << 4));
            k.write<uint64_t>(block + header::resource, block + resource);
            k.write<uint64_t>(block + header::paging_io_resource, block + paging_resource);

            write_list_head(k, block + resource);
            write_list_head(k, block + paging_resource);
            k.write<uint64_t>(block + header::fast_mutex, block + mutex);
            k.write<int32_t>(block + mutex, 1);
            write_event(k, block + mutex + fast_mutex_event, synchronization_event);
            write_list_head(k, block + header::filter_contexts);
            k.write<uint64_t>(block + header::file_context_support_pointer, block + support);

            stream.context = block;
            stream.sections = k.allocate(kernel::section_object_pointers_layout::size);

            return stream;
        }

        uint64_t make_control_area(
            driver_manager::impl& k,
            const uint64_t file_object,
            const uint32_t flags,
            const uint64_t size
        )
        {
            using area = kernel::control_area_layout;

            const auto block = k.allocate(area::size + area::segment_size);
            const auto segment = block + area::size;

            k.write<uint64_t>(block + area::segment, segment);
            write_list_head(k, block + area::list_head);

            k.write<uint64_t>(block + area::number_of_section_references, 1);
            k.write<uint32_t>(block + area::flags, flags);
            k.write<uint64_t>(block + area::file_pointer, file_object);
            k.write<uint64_t>(segment + area::segment_control_area, block);
            k.write<uint64_t>(segment + area::segment_size_of_segment, size);

            return block;
        }

        // A file has an image section while a module of the program is mapped from it or a section of it as an image
        // exists, and a data section while another section of it exists. What the cache would add is not there.
        void refresh_sections(
            driver_manager::impl& k,
            driver_manager::impl::stream_record& stream,
            const file& opened,
            const uint64_t file_object,
            const uint64_t size
        )
        {
            const windows_path path{opened.name};

            auto as_image = std::ranges::any_of(
                k.win_emu.mod_manager.modules() | std::views::values,
                [&](const mapped_module& module) { return module.module_path == path; }
            );

            auto as_data = false;
            auto& sections = k.win_emu.process.sections;

            for (const auto value : sections.handles())
            {
                const auto* entry = sections.get(value);

                if (!entry || entry->file_name.empty() || windows_path{entry->file_name} != path)
                {
                    continue;
                }

                ((entry->allocation_attributes & sec_image) != 0 ? as_image : as_data) = true;
            }

            using pointers = kernel::section_object_pointers_layout;

            if (as_image && !stream.image_area)
            {
                stream.image_area = make_control_area(k, file_object, section_is_image | section_is_file, size);
            }

            if (as_data && !stream.data_area)
            {
                stream.data_area = make_control_area(k, file_object, section_is_file, size);
            }

            k.write<uint64_t>(stream.sections + pointers::image_section_object, as_image ? stream.image_area : 0);
            k.write<uint64_t>(stream.sections + pointers::data_section_object, as_data ? stream.data_area : 0);
        }

        uint64_t make_disk_file_object(
            driver_manager::impl& k,
            const std::shared_ptr<file>& opened,
            const uint64_t handle_bits,
            const uint32_t flags
        )
        {
            const windows_path path{opened->name};
            const auto& volume = k.volume(path.get_drive().value_or('c'));
            const auto object = k.allocate_object(file_layout::size, u"File");

            k.initialize_file_object(object, volume.device, volume_relative_name(opened->name), flags);
            k.write<uint64_t>(object + file_layout::vpb, volume.vpb);
            write_access(k, object, opened->access_mask, opened->share_access);

            auto key = utils::string::to_lower(path.u16string());
            auto& stream = stream_of(k, key, opened->is_directory());

            ++stream.objects;

            k.write<uint64_t>(object + file_layout::fs_context, stream.context);
            k.write<uint64_t>(object + file_layout::fs_context2, k.allocate(open_context_size));
            k.write<uint64_t>(object + file_layout::section_object_pointer, stream.sections);

            const auto references = volume.vpb + kernel::vpb_layout::reference_count;
            k.write<uint32_t>(references, k.read<uint32_t>(references) + 1);

            if (opened->completion_association)
            {
                using context = kernel::io_completion_context_layout;

                const auto block = k.allocate(context::size);
                const auto port = opened->completion_association->completion_port;

                k.write<uint64_t>(
                    block + context::port,
                    k.handle_object(k.win_emu.process.io_completions.internal_handle(port.index).bits)
                );

                k.write<uint64_t>(block + context::key, opened->completion_association->key);
                k.write<uint64_t>(object + file_layout::completion_context, block);
            }

            k.file_objects[object] = driver_manager::impl::file_object_record{
                .opened = opened,
                .handle = handle_bits,
                .stream = std::move(key),
            };

            k.refresh_file_object(object);

            return object;
        }

        // The devices the emulator plays for the program, as the drivers of Windows that have them: by the first part
        // of the device's name, which Windows spells this way.
        struct played_device
        {
            std::u16string_view name{};
            std::u16string_view driver{};
            uint32_t type{};
        };

        constexpr std::array played_devices{
            played_device{.name = u"Afd", .driver = u"\\Driver\\AFD", .type = file_device_network},
            played_device{.name = u"KsecDD", .driver = u"\\Driver\\KSecDD", .type = file_device_ksec},
            played_device{.name = u"CNG", .driver = u"\\Driver\\CNG", .type = file_device_ksec},
            played_device{.name = u"NamedPipe", .driver = u"\\FileSystem\\Npfs", .type = file_device_named_pipe},
            played_device{.name = u"Nsi", .driver = u"\\Driver\\nsiproxy", .type = file_device_network},
            played_device{.name = u"MountPointManager", .driver = u"\\Driver\\mountmgr", .type = file_device_network},
            played_device{.name = u"ConDrv", .driver = u"\\Driver\\condrv", .type = file_device_console},
            played_device{.name = u"Tcp", .driver = u"\\Driver\\tdx", .type = file_device_network},
            played_device{.name = u"Tcp6", .driver = u"\\Driver\\tdx", .type = file_device_network},
            played_device{.name = u"Udp", .driver = u"\\Driver\\tdx", .type = file_device_network},
            played_device{.name = u"RawIp", .driver = u"\\Driver\\tdx", .type = file_device_network},
        };

        // The device of that name, whatever case it is asked for in; none for a name the emulator plays no device of.
        uint64_t played_device_object(driver_manager::impl& k, const std::u16string_view head)
        {
            const auto wanted = utils::string::to_lower(std::u16string{head});

            const auto known = std::ranges::find_if(played_devices, [&](const played_device& entry) {
                return utils::string::to_lower(std::u16string{entry.name}) == wanted;
            });

            return known == played_devices.end()
                ? 0
                : k.system_device_object(
                      u"\\Device\\" + std::u16string{known->name}, std::u16string{known->driver}, known->type
                  );
        }

        std::optional<char> drive_of_volume(driver_manager::impl& k, const std::u16string_view device)
        {
            const auto wanted = utils::string::to_lower(u"\\Device\\" + std::u16string{device});

            for (const auto drive : k.win_emu.file_sys.list_drives())
            {
                if (utils::string::to_lower(k.win_emu.file_sys.volume_device_name(drive)) == wanted)
                {
                    return drive;
                }
            }

            return std::nullopt;
        }

        // The file object of a handle to a device the emulator plays itself: the device has its name, and the rest of
        // what was opened is the file's name.
        uint64_t make_device_file_object(
            driver_manager::impl& k,
            const handle value,
            const io_device_container& container
        )
        {
            const std::u16string name{container.get_device_name()};
            const auto separator = name.find(u'\\');
            const auto head = name.substr(0, separator);
            const auto remainder = separator == std::u16string::npos ? std::u16string{} : name.substr(separator);

            uint64_t device{};
            uint64_t vpb{};
            uint32_t flags = fo_handle_created;

            if (const auto drive = drive_of_volume(k, head))
            {
                const auto& volume = k.volume(*drive);
                device = volume.device;
                vpb = volume.vpb;
                flags |= fo_volume_open;
            }
            else
            {
                device = played_device_object(k, head);

                device = device
                    ? device
                    : k.system_device_object(u"\\Device\\" + head, u"\\Driver\\" + head, file_device_unknown);
            }

            const auto object = k.allocate_object(file_layout::size, u"File");
            k.initialize_file_object(object, device, remainder, flags);
            k.write<uint64_t>(object + file_layout::vpb, vpb);
            write_access(k, object, container.granted_access, 0);

            k.file_objects[object] = driver_manager::impl::file_object_record{
                .device = container.get_internal_device<io_device>(),
                .handle = value.bits,
            };

            return object;
        }

        // Whether the handle a file object was made for still names what the object stands for.
        bool has_its_handle(driver_manager::impl& k, const driver_manager::impl::file_object_record& record)
        {
            if (!record.handle)
            {
                return false;
            }

            if (record.opened)
            {
                return k.win_emu.process.files.reference(handle_of(record.handle)) == record.opened;
            }

            const auto* container = k.win_emu.process.devices.get(handle_of(record.handle));

            return container && container->get_internal_device<io_device>() == record.device;
        }
    }

    uint64_t driver_manager::impl::system_driver_object(const std::u16string& name)
    {
        auto& driver = this->system_drivers[utils::string::to_lower(name)];

        if (driver)
        {
            return driver;
        }

        // A driver of Windows the kernel plays is in its module, with the major functions the driver has there
        // (system_population.hpp). The driver of any other device has the kernel's image for its own, and its requests
        // go to the kernel's routine that refuses them.
        using layout = kernel::driver_object_layout;

        const auto* image = this->ntoskrnl;
        const system_population::system_driver* known{};
        const played_driver_image* routines{};

        for (const auto& entry : system_population::system_drivers)
        {
            const auto module = utils::string::to_lower(std::string{entry.module});
            const auto mapped = this->system_modules.find(module);
            const auto stubs = this->driver_routines.find(module);

            if (utils::string::to_lower(std::u16string{entry.name}) == utils::string::to_lower(name)
                && mapped != this->system_modules.end() && stubs != this->driver_routines.end())
            {
                image = mapped->second;
                known = &entry;
                routines = &stubs->second;
            }
        }

        driver = this->allocate_object(layout::size, u"Driver");

        const auto extension = this->allocate(kernel::driver_extension_layout::size);

        this->write<uint16_t>(driver + layout::type, kernel::io_type_driver);
        this->write<uint16_t>(driver + layout::size_field, static_cast<uint16_t>(layout::size));
        this->write<uint32_t>(driver + layout::flags, drvo_legacy_driver | drvo_initialized);
        this->write<uint64_t>(driver + layout::driver_start, image->image_base);
        this->write<uint32_t>(driver + layout::driver_size, static_cast<uint32_t>(image->size_of_image));

        if (const auto entry = this->module_entries.find(image->image_base); entry != this->module_entries.end())
        {
            this->write<uint64_t>(driver + layout::driver_section, entry->second);
        }

        this->write<uint64_t>(driver + layout::driver_extension, extension);
        this->write_unicode_string(driver + layout::driver_name, name);

        if (known)
        {
            this->write<uint64_t>(driver + layout::driver_init, image->entry_point);
        }

        for (uint64_t major = 0; major <= kernel::irp_mj_maximum_function; ++major)
        {
            const auto routine = known ? known->routines.at(major) : uint8_t{0};

            this->write<uint64_t>(
                driver + layout::major_function + major * 8,
                routine ? routines->dispatch.at(routine - 1U) : this->invalid_request_routine
            );
        }

        // The driver's table of fast I/O is in its image, where the module was given it, or in the pool.
        if (known && known->fast_io == system_population::fast_io_place::image)
        {
            this->write<uint64_t>(driver + layout::fast_io_dispatch, routines->fast_table);
        }
        else if (known && known->fast_io == system_population::fast_io_place::pool)
        {
            const auto table = this->allocate(system_population::fast_io_dispatch_size);
            this->write_fast_io_dispatch(table, *known, *routines);
            this->write<uint64_t>(driver + layout::fast_io_dispatch, table);
        }

        this->write<uint64_t>(extension + kernel::driver_extension_layout::driver_object, driver);

        this->write_unicode_string(
            extension + kernel::driver_extension_layout::service_key_name, name.substr(name.rfind(u'\\') + 1)
        );

        return driver;
    }

    uint64_t driver_manager::impl::system_device_object(
        const std::u16string& name,
        const std::u16string& driver,
        const uint32_t device_type
    )
    {
        auto& device = this->system_devices[utils::string::to_lower(name)];

        if (!device)
        {
            // The device is not among those a program opens through the kernel: the emulator plays it for programs.
            device = this->create_device_object(this->system_driver_object(driver), 0, {}, device_type, 0);
            this->devices.at(device).name = name;
            this->write<uint32_t>(device + device_layout::flags, name.empty() ? 0 : do_device_has_name);
        }

        return device;
    }

    const driver_manager::impl::volume_record& driver_manager::impl::volume(const char drive)
    {
        const auto letter = static_cast<char>(std::tolower(static_cast<unsigned char>(drive)));
        auto& record = this->volumes[letter];

        if (record.device)
        {
            return record;
        }

        // The volume manager's device for the volume, and over it the file system's, which has no name. Only these two
        // are there: Windows has filters between them and above them.
        const auto system_drive = this->win_emu.version.get_system_root().get_drive().value_or('c');

        record.device = this->system_device_object(
            this->win_emu.file_sys.volume_device_name(letter), u"\\Driver\\volmgr", file_device_disk
        );

        this->write<uint32_t>(record.device + device_layout::characteristics, file_device_allow_appcontainer_traversal);

        this->write<uint32_t>(
            record.device + device_layout::flags,
            do_direct_io | do_device_has_name | do_bus_enumerated_device | do_power_pagable
                | (letter == system_drive ? do_system_boot_partition : 0)
        );

        record.file_system = this->create_device_object(
            this->system_driver_object(std::u16string{file_system_driver}), 0, {}, file_device_disk_file_system, 0
        );

        this->write<uint32_t>(record.file_system + device_layout::flags, do_direct_io | do_supports_transactions);
        this->write<int8_t>(record.file_system + device_layout::stack_size, 2);

        using vpb = kernel::vpb_layout;

        record.vpb = this->allocate(vpb::size);

        this->write<uint16_t>(record.vpb + vpb::type, io_type_vpb);
        this->write<uint16_t>(record.vpb + vpb::size_field, static_cast<uint16_t>(vpb::size));
        this->write<uint16_t>(record.vpb + vpb::flags, vpb_mounted);
        this->write<uint64_t>(record.vpb + vpb::device_object, record.file_system);
        this->write<uint64_t>(record.vpb + vpb::real_device, record.device);

        this->write<uint32_t>(
            record.vpb + vpb::serial_number, hardware_profile::volume_serial(this->win_emu.hardware(), letter)
        );

        this->write<uint32_t>(record.vpb + vpb::reference_count, 1);

        this->write<uint64_t>(record.device + device_layout::vpb, record.vpb);

        const auto extension = this->read<uint64_t>(record.file_system + device_layout::device_object_extension);
        this->write<uint64_t>(extension + kernel::device_object_extension_layout::vpb, record.vpb);

        return record;
    }

    void driver_manager::impl::initialize_file_object(
        const uint64_t object,
        const uint64_t device,
        const std::u16string_view file_name,
        const uint32_t flags
    )
    {
        this->write<uint16_t>(object + file_layout::type, kernel::io_type_file);
        this->write<uint16_t>(object + file_layout::size_field, static_cast<uint16_t>(file_layout::size));
        this->write<uint64_t>(object + file_layout::device_object, device);
        this->write<uint32_t>(object + file_layout::flags, flags);

        if (!file_name.empty())
        {
            this->write_unicode_string(object + file_layout::file_name, file_name);
        }

        // The event requests wait on is always there; the lock that puts them in order only for synchronous I/O.
        write_event(*this, object + file_layout::event, notification_event);

        if ((flags & fo_synchronous_io) != 0)
        {
            write_event(*this, object + file_layout::lock, synchronization_event);
        }

        write_list_head(*this, object + file_layout::irp_list);
    }

    uint64_t driver_manager::impl::file_object(const handle value)
    {
        const void* device{};
        std::shared_ptr<file> opened{};
        const io_device_container* container{};

        if (value.value.type == handle_types::device)
        {
            container = this->win_emu.process.devices.get(value);

            if (!container)
            {
                return 0;
            }

            if (const auto* own = container->get_internal_device<driver_device>())
            {
                return own->file_object();
            }

            device = container->get_internal_device<io_device>();
        }
        else if (value.value.type == handle_types::file)
        {
            opened = this->win_emu.process.files.reference(value);

            if (!opened)
            {
                return 0;
            }
        }
        else
        {
            return 0;
        }

        auto& slot = this->objects_by_handle[value.bits];

        if (slot)
        {
            const auto record = this->file_objects.find(slot);

            if (record != this->file_objects.end() && record->second.opened == opened
                && record->second.device == device)
            {
                this->refresh_file_object(slot);
                return slot;
            }

            // The handle was closed and its value went to something else. The object it had lasts for as long as a
            // driver holds it.
            const auto stale = std::exchange(slot, 0);

            if (record != this->file_objects.end() && !record->second.references)
            {
                this->release_file_object(stale);
            }
        }

        slot = opened ? make_disk_file_object(
                            *this,
                            opened,
                            value.bits,
                            open_flags(opened->create_options, opened->object_attributes, opened->is_file())
                        )
                      : make_device_file_object(*this, value, *container);

        return slot;
    }

    // What changes while a file is open: where the next synchronous request reads, how big the file is, and which
    // sections it has.
    void driver_manager::impl::refresh_file_object(const uint64_t object)
    {
        const auto record = this->file_objects.find(object);

        if (record == this->file_objects.end() || !record->second.opened)
        {
            return;
        }

        const auto& opened = *record->second.opened;
        const auto stream = this->streams.find(record->second.stream);

        this->write<uint8_t>(object + file_layout::lock_operation, opened.lock_operation ? 1 : 0);

        uint64_t size{};

        if (opened.is_file())
        {
            size = static_cast<uint64_t>(std::max<int64_t>(opened.handle.size(), 0));

            if ((this->read<uint32_t>(object + file_layout::flags) & fo_synchronous_io) != 0)
            {
                this->write<uint64_t>(
                    object + file_layout::current_byte_offset,
                    static_cast<uint64_t>(std::max<int64_t>(opened.handle.tell(), 0))
                );
            }
        }

        if (stream == this->streams.end())
        {
            return;
        }

        using header = kernel::fcb_header_layout;

        this->write<uint64_t>(
            stream->second.context + header::allocation_size, (size + cluster_size - 1) & ~(cluster_size - 1)
        );

        this->write<uint64_t>(stream->second.context + header::file_size, size);
        this->write<uint64_t>(stream->second.context + header::valid_data_length, size);

        refresh_sections(*this, stream->second, opened, object, size);
    }

    uint64_t driver_manager::impl::image_file_object()
    {
        if (this->image_file)
        {
            return this->image_file;
        }

        const auto* executable = this->win_emu.mod_manager.executable;

        if (!executable)
        {
            return 0;
        }

        const auto& path = executable->module_path;
        auto [io, status] = this->win_emu.file_sys.open_read(path);

        if (status != STATUS_SUCCESS || !io)
        {
            return 0;
        }

        // The file a process runs was opened to make the section of its image, as a program opens a file to read it,
        // and the handle is long closed.
        auto opened = std::make_shared<file>();
        opened->name = u"\\??\\" + path.u16string();
        opened->access_mask = file_read_data | file_execute | synchronize;
        opened->share_access = file_share_read | file_share_delete;
        opened->create_options = file_synchronous_io_nonalert | file_non_directory_file;
        opened->file_mode = file_synchronous_io_nonalert;
        opened->object_attributes = obj_case_insensitive;
        opened->drive_number = static_cast<uint8_t>(path.get_drive().value_or('c') - 'a' + 1);
        opened->handle = guest_file{this->win_emu.file_sys, path, u"rb", std::move(io)};

        this->image_file = make_disk_file_object(
            *this, opened, 0, open_flags(opened->create_options, opened->object_attributes, true) | fo_cleanup_complete
        );

        using process = kernel::eprocess_layout;

        this->write<uint64_t>(this->current_process + process::image_file_pointer, this->image_file);

        this->write<uint64_t>(
            this->current_process + process::audit_image_file_name,
            make_name_block(*this, this->object_name(this->image_file).value_or(std::u16string{}))
        );

        return this->image_file;
    }

    void driver_manager::impl::describe_open(
        const uint64_t object,
        const uint32_t access,
        const uint32_t share,
        const uint32_t options
    )
    {
        // A device is not cached, and the open has its handle only once the driver has taken it.
        const auto flags = open_flags(options, obj_case_insensitive, false) & ~fo_handle_created;
        this->write<uint32_t>(object + file_layout::flags, flags);

        if ((flags & fo_synchronous_io) != 0)
        {
            write_event(*this, object + file_layout::lock, synchronization_event);
        }

        write_access(*this, object, access, share);
    }

    void driver_manager::impl::mark_handle_created(const uint64_t object)
    {
        this->write<uint32_t>(
            object + file_layout::flags, this->read<uint32_t>(object + file_layout::flags) | fo_handle_created
        );
    }

    uint64_t driver_manager::impl::open_system_device(const std::u16string_view path)
    {
        constexpr std::u16string_view prefix = u"\\Device\\";

        if (!utils::string::starts_with_ignore_case(path, prefix))
        {
            return 0;
        }

        const auto separator = path.find(u'\\', prefix.size());

        const auto head = path.substr(
            prefix.size(), separator == std::u16string_view::npos ? separator : separator - prefix.size()
        );

        const auto remainder = separator == std::u16string_view::npos ? std::u16string_view{} : path.substr(separator);

        uint64_t device{};
        uint64_t vpb{};
        uint32_t flags = fo_handle_created | fo_cleanup_complete;

        if (const auto drive = drive_of_volume(*this, head))
        {
            const auto& mounted = this->volume(*drive);
            device = mounted.device;
            vpb = mounted.vpb;
            flags |= fo_volume_open;
        }
        else if (
            const auto known =
                this->system_devices.find(utils::string::to_lower(std::u16string{prefix} + std::u16string{head}));
            known != this->system_devices.end()
        )
        {
            device = known->second;
        }
        else
        {
            // A device the emulator plays is there before any program opens it.
            device = played_device_object(*this, head);
        }

        if (!device)
        {
            return 0;
        }

        // The caller holds the object, and it goes when the caller lets go of it.
        const auto object = this->allocate_object(file_layout::size, u"File");
        this->initialize_file_object(object, device, remainder, flags);
        this->write<uint64_t>(object + file_layout::vpb, vpb);
        this->file_objects[object] = file_object_record{.references = 1};

        return object;
    }

    std::optional<uint64_t> driver_manager::impl::file_handle(const uint64_t object)
    {
        const auto entry = this->file_objects.find(object);

        if (entry == this->file_objects.end())
        {
            return std::nullopt;
        }

        auto& record = entry->second;

        if (has_its_handle(*this, record))
        {
            return record.handle;
        }

        if (!record.opened)
        {
            return std::nullopt;
        }

        if (!record.kernel_handle)
        {
            record.opened->ref_count = 1;
            record.kernel_handle = this->win_emu.process.files.store_shared(record.opened).bits;
        }

        return record.kernel_handle;
    }

    void driver_manager::complete_lock_request(const uint64_t irp, const int32_t status)
    {
        auto& k = *this->impl_;
        const auto complete = k.is_setup ? k.ntoskrnl->find_export("IofCompleteRequest") : 0;

        if (!complete)
        {
            return;
        }

        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        k.write<uint64_t>(irp + kernel::irp_layout::cancel_routine, 0);
        k.write<uint64_t>(irp + kernel::irp_layout::io_status, static_cast<uint32_t>(status));
        k.write<uint64_t>(irp + kernel::irp_layout::io_status_information, 0);

        // Windows completes it in the thread that let go of the lock, which is a thread of the program.
        std::vector<impl::call_request> calls{};

        calls.push_back(
            impl::call_request{
                .prepare = [complete, irp]() -> std::pair<uint64_t, std::vector<uint64_t>> {
                    return {complete, {irp, 1}};
                },
            }
        );

        k.queue_system_job(std::move(calls), 0, true);
    }

    void driver_manager::file_closed(const uint64_t handle)
    {
        auto& k = *this->impl_;

        if (!k.is_setup)
        {
            return;
        }

        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        if (const auto mapped = k.objects_by_handle.find(handle); mapped != k.objects_by_handle.end())
        {
            const auto object = mapped->second;
            const auto record = k.file_objects.find(object);

            if (record != k.file_objects.end() && !record->second.references && object != k.image_file)
            {
                k.release_file_object(object);
            }
        }
    }

    void driver_manager::impl::reference_file_object(const uint64_t object)
    {
        const auto entry = this->file_objects.find(object);

        if (entry == this->file_objects.end())
        {
            return;
        }

        ++entry->second.references;
        this->write<uint64_t>(pointer_count_of(object), this->read<uint64_t>(pointer_count_of(object)) + 1);
    }

    void driver_manager::impl::dereference_file_object(const uint64_t object)
    {
        const auto entry = this->file_objects.find(object);

        if (entry == this->file_objects.end() || !entry->second.references)
        {
            return;
        }

        --entry->second.references;
        this->write<uint64_t>(pointer_count_of(object), this->read<uint64_t>(pointer_count_of(object)) - 1);

        if (!entry->second.references && object != this->image_file && !has_its_handle(*this, entry->second))
        {
            this->release_file_object(object);
        }
    }

    void driver_manager::impl::release_file_object(const uint64_t object)
    {
        const auto entry = this->file_objects.find(object);

        if (entry == this->file_objects.end())
        {
            return;
        }

        const auto record = std::move(entry->second);

        this->file_objects.erase(entry);

        if (record.kernel_handle)
        {
            byte_range_locks::forget_handle(
                this->win_emu.process, this->win_emu.process.reference_of(make_handle(record.kernel_handle))
            );

            this->win_emu.process.files.erase(record.kernel_handle);
        }

        if (!this->win_emu.process.waiting_file_locks.empty())
        {
            byte_range_locks::withdraw(this->win_emu.process, [object](const waiting_file_lock& waiting) {
                return waiting.file_object == object;
            });

            byte_range_locks::settle(this->win_emu);
        }

        if (const auto mapped = this->objects_by_handle.find(record.handle);
            mapped != this->objects_by_handle.end() && mapped->second == object)
        {
            this->objects_by_handle.erase(mapped);
        }

        if (const auto stream = this->streams.find(record.stream); stream != this->streams.end())
        {
            using area = kernel::control_area_layout;

            auto& shared = stream->second;

            if (--shared.objects == 0)
            {
                for (const auto block : {shared.context, shared.sections, shared.data_area, shared.image_area})
                {
                    if (block)
                    {
                        this->free(block);
                    }
                }

                this->streams.erase(stream);
            }
            else
            {
                for (const auto block : {shared.data_area, shared.image_area})
                {
                    if (block && this->read<uint64_t>(block + area::file_pointer) == object)
                    {
                        this->write<uint64_t>(block + area::file_pointer, 0);
                    }
                }
            }
        }

        if (const auto vpb = this->read<uint64_t>(object + file_layout::vpb); vpb && record.opened)
        {
            const auto references = vpb + kernel::vpb_layout::reference_count;
            this->write<uint32_t>(references, this->read<uint32_t>(references) - 1);
        }

        for (const auto field : {
                 file_layout::fs_context2,
                 file_layout::completion_context,
                 file_layout::file_name + kernel::unicode_string_layout::buffer,
             })
        {
            if (const auto block = this->read<uint64_t>(object + field))
            {
                this->free(block);
            }
        }

        this->free(object);
    }

    std::u16string driver_manager::impl::device_name(const uint64_t device) const
    {
        const auto entry = this->devices.find(device);
        return entry == this->devices.end() ? std::u16string{} : entry->second.name;
    }

    std::optional<std::u16string> driver_manager::impl::object_name(const uint64_t object)
    {
        if (this->devices.contains(object))
        {
            return this->device_name(object);
        }

        const auto type = this->type_of_object(object);

        if (type && type == this->object_type(u"File"))
        {
            return this->device_name(this->read<uint64_t>(object + file_layout::device_object))
                + this->read_unicode_string(object + file_layout::file_name);
        }

        if (type && type == this->object_type(u"Driver"))
        {
            return this->read_unicode_string(object + kernel::driver_object_layout::driver_name);
        }

        return std::nullopt;
    }

    uint64_t driver_manager::impl::related_device(const uint64_t file_object, const bool top) const
    {
        const auto mounted_on = [&](const uint64_t vpb) {
            return vpb ? this->read<uint64_t>(vpb + kernel::vpb_layout::device_object) : 0;
        };

        const auto device = this->read<uint64_t>(file_object + file_layout::device_object);
        auto base = mounted_on(this->read<uint64_t>(file_object + file_layout::vpb));

        if (!base && device && (this->read<uint32_t>(file_object + file_layout::flags) & fo_direct_device_open) == 0)
        {
            base = mounted_on(this->read<uint64_t>(device + device_layout::vpb));
        }

        if (!base)
        {
            base = device;
        }

        return top && base ? this->attached_top(base) : base;
    }

    namespace kernel
    {
        namespace
        {
            uint64_t status(const ntstatus value)
            {
                return static_cast<uint32_t>(value);
            }

            template <typename T>
            void write_out(api_call& c, const uint64_t address, const T value)
            {
                if (address)
                {
                    c.kernel.write<T>(address, value);
                }
            }

            uint64_t io_get_related_device_object(api_call& c)
            {
                return c.kernel.related_device(c.arg(0), true);
            }

            uint64_t io_get_base_file_system_device_object(api_call& c)
            {
                return c.kernel.related_device(c.arg(0), false);
            }

            // IoGetDiskDeviceObject(FileSystemDeviceObject, DiskDeviceObject): the device a file system's device is
            // mounted on. A device that has a VPB of its own is no file system's.
            uint64_t io_get_disk_device_object(api_call& c)
            {
                auto& k = c.kernel;
                const auto device = c.arg(0);

                if (k.read<uint64_t>(device + device_object_layout::vpb))
                {
                    return status(status_invalid_parameter);
                }

                const auto extension = k.read<uint64_t>(device + device_object_layout::device_object_extension);
                const auto vpb = extension ? k.read<uint64_t>(extension + device_object_extension_layout::vpb) : 0;

                if (!vpb)
                {
                    return status(status_invalid_parameter);
                }

                if (!k.read<uint32_t>(vpb + vpb_layout::reference_count)
                    || (k.read<uint16_t>(vpb + vpb_layout::flags) & vpb_mounted) == 0)
                {
                    return status(status_volume_dismounted);
                }

                write_out<uint64_t>(c, c.arg(1), k.read<uint64_t>(vpb + vpb_layout::real_device));

                return status(status_success);
            }

            // ObQueryNameString(Object, ObjectNameInfo, Length, ReturnLength): the name behind a UNICODE_STRING, with
            // a terminator. A file's is its device's and then its own, and a buffer that takes the first and not the
            // second overflows; an object without a name has an empty string.
            uint64_t ob_query_name_string(api_call& c)
            {
                auto& k = c.kernel;
                const auto object = c.arg(0);
                const auto info = c.arg(1);
                const auto length = static_cast<uint32_t>(c.arg(2));
                const auto name = k.object_name(object).value_or(std::u16string{});
                const auto text_bytes = name.size() * sizeof(char16_t);
                const auto needed = unicode_string_layout::size + (name.empty() ? 0 : text_bytes + sizeof(char16_t));

                write_out<uint32_t>(c, c.arg(3), static_cast<uint32_t>(needed));

                const auto is_file = k.file_objects.contains(object)
                    || k.type_of_object(object) == k.object_type(u"File");

                const auto device = is_file
                    ? k.device_name(k.read<uint64_t>(object + file_object_layout::device_object))
                    : name;

                const auto device_part = unicode_string_layout::size
                    + (device.empty() ? 0 : (device.size() + 1) * sizeof(char16_t));

                if (!info || length < device_part)
                {
                    return status(status_info_length_mismatch);
                }

                if (length < needed)
                {
                    return status(status_buffer_overflow);
                }

                const auto text = info + unicode_string_layout::size;

                k.write<uint16_t>(info + unicode_string_layout::length, static_cast<uint16_t>(text_bytes));

                k.write<uint16_t>(
                    info + unicode_string_layout::maximum_length,
                    static_cast<uint16_t>(name.empty() ? 0 : text_bytes + sizeof(char16_t))
                );

                k.write<uint64_t>(info + unicode_string_layout::buffer, name.empty() ? 0 : text);

                if (!name.empty())
                {
                    c.win_emu.memory.write_memory(text, name.data(), text_bytes);
                    k.write<uint16_t>(text + text_bytes, 0);
                }

                return status(status_success);
            }

            std::optional<std::u16string> dos_name_of_volume(api_call& c, const uint64_t device)
            {
                for (const auto& [drive, volume] : c.kernel.volumes)
                {
                    if (volume.device == device)
                    {
                        return std::u16string{
                            static_cast<char16_t>(std::toupper(static_cast<unsigned char>(drive))),
                            u':',
                        };
                    }
                }

                return std::nullopt;
            }

            // IoVolumeDeviceToDosName(VolumeDeviceObject, DosName): the drive letter of a volume, in a buffer the
            // caller frees.
            uint64_t io_volume_device_to_dos_name(api_call& c)
            {
                auto& k = c.kernel;
                const auto name = dos_name_of_volume(c, c.arg(0));

                if (!name || !c.arg(1))
                {
                    return status(status_invalid_parameter);
                }

                const auto bytes = name->size() * sizeof(char16_t);
                const auto buffer = k.allocate(bytes + sizeof(char16_t));

                c.win_emu.memory.write_memory(buffer, name->data(), bytes);

                k.write<uint16_t>(c.arg(1) + unicode_string_layout::length, static_cast<uint16_t>(bytes));

                k.write<uint16_t>(
                    c.arg(1) + unicode_string_layout::maximum_length, static_cast<uint16_t>(bytes + sizeof(char16_t))
                );

                k.write<uint64_t>(c.arg(1) + unicode_string_layout::buffer, buffer);

                return status(status_success);
            }

            // IoQueryFileDosDeviceName(FileObject, ObjectNameInformation): the path of a file as programs name it, in
            // a block the caller frees.
            uint64_t io_query_file_dos_device_name(api_call& c)
            {
                auto& k = c.kernel;
                const auto object = c.arg(0);
                const auto volume = dos_name_of_volume(c, k.read<uint64_t>(object + file_object_layout::device_object));

                if (!volume || !c.arg(1))
                {
                    return status(status_invalid_device_request);
                }

                k.write<uint64_t>(
                    c.arg(1),
                    make_name_block(k, *volume + k.read_unicode_string(object + file_object_layout::file_name))
                );

                return status(status_success);
            }

            // PsReferenceProcessFilePointer(Process, FileObject): the file of the section a process runs, which only
            // the program's process has here.
            uint64_t ps_reference_process_file_pointer(api_call& c)
            {
                auto& k = c.kernel;
                const auto object = c.arg(0) == k.current_process ? k.image_file_object() : 0;

                if (!object)
                {
                    return status(status_unsuccessful);
                }

                k.reference_file_object(object);
                write_out<uint64_t>(c, c.arg(1), object);

                return status(status_success);
            }

            // SeLocateProcessImageName(Process, ImageFileName): the name of the file a process runs as the object
            // manager has it, in a block the caller frees; an empty one for a process that has none.
            uint64_t se_locate_process_image_name(api_call& c)
            {
                auto& k = c.kernel;
                const auto object = c.arg(0) == k.current_process ? k.image_file_object() : 0;

                write_out<uint64_t>(
                    c,
                    c.arg(1),
                    make_name_block(k, object ? k.object_name(object).value_or(std::u16string{}) : std::u16string{})
                );

                return status(status_success);
            }

            // FsRtlGetFileSize(FileObject, FileSize)
            uint64_t fs_rtl_get_file_size(api_call& c)
            {
                auto& k = c.kernel;
                const auto record = k.file_objects.find(c.arg(0));

                if (record == k.file_objects.end() || !record->second.opened)
                {
                    return status(status_invalid_device_request);
                }

                if (record->second.opened->is_directory())
                {
                    return status(status_file_is_a_directory);
                }

                write_out<uint64_t>(
                    c, c.arg(1), static_cast<uint64_t>(std::max<int64_t>(record->second.opened->handle.size(), 0))
                );

                return status(status_success);
            }

            constexpr uint8_t irp_mn_query_directory = 0x01;
            constexpr uint32_t irp_nocache = 0x1;
            constexpr uint32_t irp_paging_io = 0x2;
            constexpr uint32_t irp_synchronous_paging_io = 0x40;
            constexpr uint64_t sector_mask = 0x1FF;

            // In a stack location, after the length every request begins with: Parameters.Read.ByteOffset,
            // Parameters.QueryFile.FileInformationClass and Parameters.QueryVolume.FsInformationClass,
            // Parameters.QueryDirectory.FileName and FileInformationClass.
            constexpr uint64_t parameter_byte_offset = 0x10;
            constexpr uint64_t parameter_information_class = 0x8;
            constexpr uint64_t parameter_directory_name = 0x8;
            constexpr uint64_t parameter_directory_class = 0x10;

            // Parameters.SetFile: the file object of the directory a file moves to, and ReplaceIfExists or AdvanceOnly.
            constexpr uint64_t parameter_target_file = 0x10;
            constexpr uint64_t parameter_replace = 0x18;

            // Parameters.LockControl: the address of the length, then the key and the offset. Parameters.Read and
            // Parameters.Write have their key in the same place.
            constexpr uint64_t parameter_key = 0x8;

            constexpr uint8_t irp_mn_lock = 0x01;
            constexpr uint8_t irp_mn_unlock_single = 0x02;
            constexpr uint8_t irp_mn_unlock_all = 0x03;
            constexpr uint8_t irp_mn_unlock_all_by_key = 0x04;

            constexpr uint8_t sl_fail_immediately = 0x01;
            constexpr uint8_t sl_exclusive_lock = 0x02;
            constexpr uint8_t sl_pending_returned = 0x01;

            constexpr std::string_view lock_cancel_routine = "FsRtlPrivateCancelFileLockIrp";

            // ByteOffset.LowPart of a write that goes to the end of the file, when HighPart is -1.
            constexpr uint32_t file_write_to_end_of_file = 0xFFFFFFFF;

            // FILE_INFORMATION_CLASS
            constexpr uint32_t file_basic_information = 4;
            constexpr uint32_t file_standard_information = 5;
            constexpr uint32_t file_rename_information = 10;
            constexpr uint32_t file_disposition_information = 13;
            constexpr uint32_t file_position_information = 14;
            constexpr uint32_t file_allocation_information = 19;
            constexpr uint32_t file_end_of_file_information = 20;
            constexpr uint32_t file_disposition_information_ex = 64;
            constexpr uint32_t file_disposition_delete = 0x1;

            constexpr uint32_t fast_basic_information_size = 0x28;
            constexpr uint32_t fast_standard_information_size = 0x18;
            constexpr uint32_t fast_network_open_information_size = 0x38;

            constexpr ntstatus status_cant_wait = static_cast<ntstatus>(0xC00000D8);

            // FILE_RENAME_INFORMATION
            constexpr uint64_t rename_root_directory = 0x8;
            constexpr uint64_t rename_file_name_length = 0x10;
            constexpr uint64_t rename_file_name = 0x14;

            uint64_t complete_now(api_call& c, const uint64_t irp, const ntstatus result)
            {
                auto& k = c.kernel;
                k.write<uint64_t>(irp + irp_layout::io_status, status(result));
                k.write<uint64_t>(irp + irp_layout::io_status_information, 0);

                const auto finished = [result](vcpu_context& vcpu) {
                    vcpu.x64_cpu().reg(x86_register::rax, status(result));
                };

                if (!k.complete_irp(c.vcpu, irp, c.return_address(), finished))
                {
                    c.deferred = true;
                }

                return status(result);
            }

            // Where the data of a request goes: what a memory descriptor list describes, a copy in system space, or
            // the buffer of whoever sent the request.
            uint64_t request_buffer(api_call& c, const uint64_t irp)
            {
                auto& k = c.kernel;

                if (const auto mdl = k.read<uint64_t>(irp + irp_layout::mdl_address))
                {
                    const auto mapped = (k.read<uint16_t>(mdl + mdl_layout::mdl_flags)
                                         & (mdl_mapped_to_system_va | mdl_source_is_nonpaged_pool))
                        != 0;

                    return mapped ? k.read<uint64_t>(mdl + mdl_layout::mapped_system_va)
                                  : k.read<uint64_t>(mdl + mdl_layout::start_va)
                            + k.read<uint32_t>(mdl + mdl_layout::byte_offset);
                }

                const auto buffered = (k.read<uint32_t>(irp + irp_layout::flags) & irp_buffered_io) != 0;

                return k.read<uint64_t>(irp + (buffered ? irp_layout::system_buffer : irp_layout::user_buffer));
            }

            // The routine of a driver the kernel plays that answers no request.
            uint64_t refuse_request(api_call& c)
            {
                return complete_now(c, c.arg(1), status_invalid_device_request);
            }

            // What a request to the file system comes to: the status it is completed with at once, or the system call
            // that answers it and what is put right once that has returned.
            struct file_request
            {
                std::optional<ntstatus> status{};
                std::string_view routine{};
                std::vector<uint64_t> arguments{};

                // Where the file is read and written next, for a request that pages and leaves that alone.
                std::optional<int64_t> kept_position{};

                // Pool the system call is handed in place of the request's own buffer.
                uint64_t scratch{};

                // What FILE_OBJECT.DeletePending becomes when the request succeeds.
                std::optional<uint8_t> delete_pending{};
            };

            file_request answered(const ntstatus status)
            {
                return file_request{.status = status};
            }

            struct request_view
            {
                uint64_t irp{};
                uint64_t stack{};
                uint64_t parameters{};
                uint64_t length{};
                uint64_t handle{};
                const file* opened{};
            };

            // IoGetRequestorProcess: the process of the thread a request was made in - the one that thread was attached
            // to then, if the request says so - and none for a request of no thread.
            uint64_t requestor_process(driver_manager::impl& k, const uint64_t irp)
            {
                const auto thread = k.read<uint64_t>(irp + irp_layout::thread);
                const auto environment = k.read<uint8_t>(irp + irp_layout::apc_environment);

                if (!thread || environment > 1)
                {
                    return 0;
                }

                return k.read<uint64_t>(
                    thread + (environment == 0 ? ethread_layout::process : ethread_layout::apc_state_process)
                );
            }

            // The process a lock is asked for, as byte_range_locks names processes: the program is the one that makes
            // the system calls, and what is asked for no process has an owner that is no process.
            uint64_t lock_process(const driver_manager::impl& k, const uint64_t process)
            {
                constexpr auto nobody = ~uint64_t{0};

                if (process == k.current_process)
                {
                    return 0;
                }

                return process ? process : nobody;
            }

            // IRP_MJ_READ and IRP_MJ_WRITE. A transfer that goes past the cache is in whole sectors, and one that pages
            // leaves the place the file is read and written at where it was. A write that pages never makes the file
            // longer: it is cut at the end of the file, and past the end it writes nothing. The locks of the file's
            // ranges are asked for the open, the process and the key of the request, and never for one that pages.
            file_request describe_transfer(api_call& c, const request_view& request, const bool write)
            {
                auto& k = c.kernel;
                const auto flags = k.read<uint32_t>(request.irp + irp_layout::flags);
                const auto paging = (flags & (irp_paging_io | irp_synchronous_paging_io)) != 0;
                const auto offset_address = request.parameters + parameter_byte_offset;
                const auto offset = k.read<uint64_t>(offset_address);

                // FILE_WRITE_TO_END_OF_FILE and FILE_USE_FILE_POINTER_POSITION name no place of their own.
                const auto placed = (offset >> 32) != 0xFFFFFFFF;
                auto length = request.length;

                if (request.opened->is_directory())
                {
                    return answered(status_invalid_device_request);
                }

                if ((paging || (flags & irp_nocache) != 0) && (((placed ? offset : 0) | length) & sector_mask) != 0)
                {
                    return answered(status_invalid_parameter);
                }

                if (auto& process = c.win_emu.process; !paging && !process.file_locks.empty())
                {
                    auto start = offset;

                    if (!placed)
                    {
                        const auto at_end = write && static_cast<uint32_t>(offset) == file_write_to_end_of_file;

                        start = static_cast<uint64_t>(
                            std::max<int64_t>(at_end ? request.opened->handle.size() : request.opened->handle.tell(), 0)
                        );
                    }

                    const byte_range_locks::owner who{
                        .file = k.win_emu.process.reference_of(make_handle(request.handle)),
                        .process = lock_process(k, requestor_process(k, request.irp)),
                        .key = k.read<uint32_t>(request.parameters + parameter_key),
                    };

                    const byte_range_locks::range where{.offset = start, .length = length};
                    const auto path = request.opened->handle.path().u16string();

                    if (!(write ? byte_range_locks::can_write(process, path, who, where)
                                : byte_range_locks::can_read(process, path, who, where)))
                    {
                        return answered(status_file_lock_conflict);
                    }
                }

                file_request answer{};

                if (paging)
                {
                    answer.kept_position = request.opened->handle.tell();
                }

                if (write)
                {
                    const auto size = static_cast<uint64_t>(std::max<int64_t>(request.opened->handle.size(), 0));

                    if (length == 0 || (paging && (!placed || offset >= size)))
                    {
                        return answered(status_success);
                    }

                    if (paging)
                    {
                        length = std::min(length, size - offset);
                    }
                }

                answer.routine = write ? "NtWriteFile" : "NtReadFile";

                answer.arguments = {
                    request.handle,
                    0,
                    0,
                    0,
                    request.irp + irp_layout::io_status,
                    request_buffer(c, request.irp),
                    length,
                    offset_address,
                    0,
                };

                return answer;
            }

            // IRP_MJ_SET_INFORMATION: the changes the emulator makes to a file, each as the system call makes it. A
            // file system answers STATUS_INVALID_PARAMETER for a class it has nothing for.
            file_request describe_change(api_call& c, const request_view& request)
            {
                auto& k = c.kernel;
                const auto information_class = k.read<uint32_t>(request.parameters + parameter_information_class);
                const auto buffer = k.read<uint64_t>(request.irp + irp_layout::system_buffer);
                file_request answer{.routine = "NtSetInformationFile"};
                auto information = buffer;

                switch (information_class)
                {
                case file_basic_information:
                case file_position_information:
                case file_allocation_information:
                    break;

                case file_disposition_information:
                    if (request.length < sizeof(uint8_t))
                    {
                        return answered(status_invalid_parameter);
                    }

                    answer.delete_pending = static_cast<uint8_t>(k.read<uint8_t>(buffer) != 0);
                    break;

                case file_disposition_information_ex:
                    if (request.length < sizeof(uint32_t))
                    {
                        return answered(status_invalid_parameter);
                    }

                    answer.delete_pending = static_cast<uint8_t>(k.read<uint32_t>(buffer) & file_disposition_delete);
                    break;

                case file_end_of_file_information:
                    if (request.length < sizeof(uint64_t))
                    {
                        return answered(status_invalid_parameter);
                    }

                    // What the lazy writer sends only ever moves the end forward (AdvanceOnly).
                    if (k.read<uint8_t>(request.parameters + parameter_replace) != 0
                        && k.read<uint64_t>(buffer)
                            <= static_cast<uint64_t>(std::max<int64_t>(request.opened->handle.size(), 0)))
                    {
                        return answered(status_success);
                    }

                    break;

                case file_rename_information: {
                    // The I/O manager opens the directory a file moves to and hands on its file object; without one the
                    // file stays in its directory, and the request names the file alone. Whether a file of that name
                    // is replaced is in the stack location, and the handle of a directory in the buffer means nothing.
                    if (k.read<uint64_t>(request.parameters + parameter_target_file) != 0)
                    {
                        return answered(status_invalid_device_request);
                    }

                    if (request.length < rename_file_name)
                    {
                        return answered(status_invalid_parameter);
                    }

                    const auto name_length = k.read<uint32_t>(buffer + rename_file_name_length);

                    if (name_length > request.length - rename_file_name)
                    {
                        return answered(status_invalid_parameter);
                    }

                    std::u16string name(name_length / 2, u'\0');
                    c.win_emu.memory.read_memory(buffer + rename_file_name, name.data(), name.size() * 2);

                    if (name.empty() || name.find_first_of(u"\\/") != std::u16string::npos)
                    {
                        return answered(status_object_name_invalid);
                    }

                    if (name.find(u':') != std::u16string::npos)
                    {
                        return answered(status_invalid_device_request);
                    }

                    const auto copy = c.win_emu.memory.read_memory(buffer, static_cast<size_t>(request.length));
                    answer.scratch = k.allocate(copy.size());
                    c.win_emu.memory.write_memory(answer.scratch, copy.data(), copy.size());
                    k.write<uint8_t>(answer.scratch, k.read<uint8_t>(request.parameters + parameter_replace));
                    k.write<uint64_t>(answer.scratch + rename_root_directory, 0);
                    information = answer.scratch;
                    break;
                }

                default:
                    return answered(status_invalid_parameter);
                }

                answer.arguments = {
                    request.handle,
                    request.irp + irp_layout::io_status,
                    information,
                    request.length,
                    information_class,
                };

                return answer;
            }

            file_request describe_query(api_call& c, const request_view& request, const std::string_view routine)
            {
                auto& k = c.kernel;

                return file_request{
                    .routine = routine,
                    .arguments = {
                        request.handle,
                        request.irp + irp_layout::io_status,
                        k.read<uint64_t>(request.irp + irp_layout::system_buffer),
                        request.length,
                        k.read<uint32_t>(request.parameters + parameter_information_class),
                    },
                };
            }

            file_request describe_listing(api_call& c, const request_view& request)
            {
                auto& k = c.kernel;

                if (k.read<uint8_t>(request.stack + io_stack_location_layout::minor_function) != irp_mn_query_directory)
                {
                    return answered(status_invalid_device_request);
                }

                return file_request{
                    .routine = "NtQueryDirectoryFileEx",
                    .arguments = {
                        request.handle,
                        0,
                        0,
                        0,
                        request.irp + irp_layout::io_status,
                        request_buffer(c, request.irp),
                        request.length,
                        k.read<uint32_t>(request.parameters + parameter_directory_class),
                        k.read<uint8_t>(request.stack + io_stack_location_layout::flags),
                        k.read<uint64_t>(request.parameters + parameter_directory_name),
                    },
                };
            }

            using settled_requests = std::vector<std::pair<uint64_t, ntstatus>>;

            // Completes requests one after another, each with its status. Tells whether all of them were completed
            // before it returned; if not, finished runs once the last one is.
            bool complete_each(
                driver_manager::impl& k,
                vcpu_context& vcpu,
                const settled_requests& requests,
                size_t index,
                const uint64_t resume,
                const std::function<void(vcpu_context&)>& finished
            )
            {
                for (; index < requests.size(); ++index)
                {
                    const auto [irp, result] = requests[index];
                    k.write<uint64_t>(irp + irp_layout::io_status, status(result));
                    k.write<uint64_t>(irp + irp_layout::io_status_information, 0);

                    const auto rest = [&k, requests, index, resume, finished](vcpu_context& current) {
                        if (complete_each(k, current, requests, index + 1, resume, finished))
                        {
                            finished(current);
                        }
                    };

                    if (!k.complete_irp(vcpu, irp, resume, rest))
                    {
                        return false;
                    }
                }

                return true;
            }

            // Requests that waited for a lock are over, with it or without. Those of the program are told at once;
            // those of drivers lose their cancel routine and are added to what the caller completes.
            void sort_out(
                api_call& c,
                const std::vector<waiting_file_lock>& requests,
                const ntstatus result,
                settled_requests& of_drivers
            )
            {
                for (const auto& request : requests)
                {
                    if (request.irp)
                    {
                        c.kernel.write<uint64_t>(request.irp + irp_layout::cancel_routine, 0);
                        of_drivers.emplace_back(request.irp, result);
                    }
                    else
                    {
                        byte_range_locks::finish(c.win_emu, request, static_cast<NTSTATUS>(result));
                    }
                }
            }

            // The requests that wait for a lock of the owner's, taken out of the queue: when all the locks of an owner
            // are let go, FsRtl ends such requests with STATUS_RANGE_NOT_LOCKED.
            settled_requests withdraw_waiting_locks(
                api_call& c,
                const byte_range_locks::owner& who,
                const bool with_key
            )
            {
                settled_requests of_drivers{};

                const auto withdrawn = byte_range_locks::withdraw(
                    c.win_emu.process, [&](const waiting_file_lock& waiting) {
                        const auto& asked = waiting.lock;

                        return asked.owner == who.file && asked.process == who.process
                            && (!with_key || asked.key == who.key);
                    }
                );

                sort_out(c, withdrawn, status_range_not_locked, of_drivers);

                return of_drivers;
            }

            // What follows when locks have gone, before the routine that let them go answers: the requests in `ended`
            // are completed, then those that waited for a range that is free now, which have their lock, and then the
            // request that unlocked, if a request did - all in the thread that unlocked, as FsRtl does it.
            uint64_t answer_after_unlock(
                api_call& c,
                settled_requests ended,
                const std::optional<std::pair<uint64_t, ntstatus>>& own,
                const uint64_t answer
            )
            {
                auto& k = c.kernel;

                sort_out(c, byte_range_locks::grant(c.win_emu.process), status_success, ended);

                if (own)
                {
                    ended.push_back(*own);
                }

                const auto finished = [answer](vcpu_context& vcpu) {
                    vcpu.x64_cpu().reg(x86_register::rax, answer);
                };

                if (!complete_each(k, c.vcpu, ended, 0, c.return_address(), finished))
                {
                    c.deferred = true;
                }

                return answer;
            }

            // FsRtlPrivateCancelFileLockIrp(DeviceObject, Irp), the cancel routine of a lock request that waits: it
            // lets go of the cancel spin lock, takes the request out of the queue and completes it with
            // STATUS_CANCELLED. FsRtl calls it without a device, and without the spin lock, for a request that was
            // cancelled before it came to wait.
            uint64_t cancel_lock_request(api_call& c)
            {
                auto& k = c.kernel;
                const auto irp = c.arg(1);

                if (c.arg(0))
                {
                    c.cpu.reg(x86_register::cr8, k.read<uint8_t>(irp + irp_layout::cancel_irql) & 0xF);
                }

                byte_range_locks::withdraw(c.win_emu.process, [irp](const waiting_file_lock& waiting) {
                    return waiting.irp == irp;
                });

                return complete_now(c, irp, status_cancelled);
            }

            // IRP_MJ_LOCK_CONTROL, as FsRtlProcessFileLock answers it for a file system: a lock, the end of one lock,
            // or the end of all the locks of who asks - whatever their keys, or with the key of the request. A lock
            // belongs to the open, to the process the request is made for and to the key. One that cannot be had at
            // once is refused when the request says so (SL_FAIL_IMMEDIATELY); otherwise the request is marked pending
            // and stays with the file system until its range is free, when it is completed with the lock taken; it
            // has FsRtl's cancel routine meanwhile, and one that is cancelled already is ended at once. Ntfs locks the
            // bytes of files only.
            uint64_t control_locks(api_call& c, const request_view& request, const uint64_t file_object)
            {
                auto& k = c.kernel;
                auto& process = c.win_emu.process;

                if (request.opened->is_directory())
                {
                    return complete_now(c, request.irp, status_invalid_parameter);
                }

                const auto minor = k.read<uint8_t>(request.stack + io_stack_location_layout::minor_function);
                const auto flags = k.read<uint8_t>(request.stack + io_stack_location_layout::flags);

                const byte_range_locks::owner who{
                    .file = k.win_emu.process.reference_of(make_handle(request.handle)),
                    .process = lock_process(k, requestor_process(k, request.irp)),
                    .key = k.read<uint32_t>(request.parameters + parameter_key),
                };

                const auto path = request.opened->handle.path().u16string();

                const auto range = [&] {
                    const auto length = k.read<uint64_t>(request.parameters);

                    return byte_range_locks::range{
                        .offset = k.read<uint64_t>(request.parameters + parameter_byte_offset),
                        .length = length ? k.read<uint64_t>(length) : 0,
                    };
                };

                settled_requests ended{};
                ntstatus result{};

                switch (minor)
                {
                case irp_mn_lock: {
                    const auto where = range();
                    const auto exclusive = (flags & sl_exclusive_lock) != 0;

                    result = static_cast<ntstatus>(byte_range_locks::lock(process, path, who, where, exclusive));

                    if (result != status_lock_not_granted || (flags & sl_fail_immediately) != 0)
                    {
                        return complete_now(c, request.irp, result);
                    }

                    const auto control = k.read<uint8_t>(request.stack + io_stack_location_layout::control);
                    k.write<uint8_t>(request.stack + io_stack_location_layout::control, control | sl_pending_returned);

                    if (k.read<uint8_t>(request.irp + irp_layout::cancel) != 0)
                    {
                        const auto pending = [](vcpu_context& vcpu) {
                            vcpu.x64_cpu().reg(x86_register::rax, status(status_pending));
                        };

                        if (!complete_each(
                                k, c.vcpu, {{request.irp, status_cancelled}}, 0, c.return_address(), pending
                            ))
                        {
                            c.deferred = true;
                        }

                        return status(status_pending);
                    }

                    k.write<uint64_t>(
                        request.irp + irp_layout::cancel_routine, k.internal_routine(lock_cancel_routine)
                    );

                    byte_range_locks::enqueue(
                        process,
                        waiting_file_lock{
                            .path = path,
                            .lock =
                                {
                                    .offset = where.offset,
                                    .length = where.length,
                                    .key = who.key,
                                    .exclusive = exclusive,
                                    .owner = who.file,
                                    .process = who.process,
                                },
                            .irp = request.irp,
                            .file_object = file_object,
                        }
                    );

                    return status(status_pending);
                }

                case irp_mn_unlock_single:
                    result = static_cast<ntstatus>(byte_range_locks::unlock(process, path, who, range()));
                    break;

                case irp_mn_unlock_all:
                case irp_mn_unlock_all_by_key: {
                    const auto with_key = minor == irp_mn_unlock_all_by_key;
                    result = static_cast<ntstatus>(byte_range_locks::unlock_all(process, path, who, with_key));
                    ended = withdraw_waiting_locks(c, who, with_key);
                    break;
                }

                default:
                    return complete_now(c, request.irp, status_invalid_device_request);
                }

                return answer_after_unlock(c, std::move(ended), std::pair{request.irp, result}, status(result));
            }

            // The routine the requests to the file system go to, whichever of the file system's routines in its module
            // a request came through. A request about a file of the emulator is answered as the system call of its
            // kind is answered for a handle, through the handle the file object has (file_handle): reads and writes,
            // queries about the file and about its volume, changes to the file, and the entries of a directory. The
            // locks of a file's ranges it answers itself, with the rules the system calls have (byte_range_locks).
            // Requests that end the use of a file object have nothing to do - what is written is on the disk when the
            // write returns - and the others are refused.
            uint64_t file_system_dispatch(api_call& c)
            {
                auto& k = c.kernel;
                const auto irp = c.arg(1);
                const auto stack = k.read<uint64_t>(irp + irp_layout::current_stack_location);
                const auto major = k.read<uint8_t>(stack + io_stack_location_layout::major_function);
                const auto file = k.read<uint64_t>(stack + io_stack_location_layout::file_object);
                const auto parameters = stack + io_stack_location_layout::parameters;

                if (major == irp_mj_cleanup || major == irp_mj_close || major == irp_mj_flush_buffers)
                {
                    return complete_now(c, irp, status_success);
                }

                const auto record = k.file_objects.find(file);
                const auto opened = record == k.file_objects.end() ? nullptr : record->second.opened;
                const auto handle = opened ? k.file_handle(file) : std::nullopt;

                if (!handle)
                {
                    return complete_now(c, irp, status_invalid_device_request);
                }

                const request_view request{
                    .irp = irp,
                    .stack = stack,
                    .parameters = parameters,
                    .length = k.read<uint32_t>(parameters),
                    .handle = *handle,
                    .opened = opened.get(),
                };

                file_request answer{};

                switch (major)
                {
                case irp_mj_read:
                case irp_mj_write:
                    answer = describe_transfer(c, request, major == irp_mj_write);
                    break;

                case irp_mj_query_information:
                    answer = describe_query(c, request, "NtQueryInformationFile");
                    break;

                case irp_mj_query_volume_information:
                    answer = describe_query(c, request, "NtQueryVolumeInformationFile");
                    break;

                case irp_mj_set_information:
                    answer = describe_change(c, request);
                    break;

                case irp_mj_directory_control:
                    answer = describe_listing(c, request);
                    break;

                case irp_mj_lock_control:
                    return control_locks(c, request, file);

                default:
                    answer = answered(status_invalid_device_request);
                    break;
                }

                const auto function = answer.status ? 0 : k.find_ntdll_export(answer.routine);

                if (!function)
                {
                    k.free(answer.scratch);
                    return complete_now(c, irp, answer.status.value_or(status_invalid_device_request));
                }

                k.write<uint64_t>(irp + irp_layout::io_status, 0);
                k.write<uint64_t>(irp + irp_layout::io_status_information, 0);

                // describe_transfer has asked the locks of the file.
                c.vcpu.thread().file_locks_decided = major == irp_mj_read || major == irp_mj_write;

                k.call(
                    c.vcpu,
                    function,
                    answer.arguments,
                    c.return_address(),
                    [&k,
                     irp,
                     file,
                     kept_position = answer.kept_position,
                     scratch = answer.scratch,
                     delete_pending = answer.delete_pending,
                     resume = c.return_address()](vcpu_context& vcpu, const uint64_t result) {
                        vcpu.thread().file_locks_decided = false;

                        auto outcome = static_cast<ntstatus>(result);

                        if (outcome == status_pending)
                        {
                            outcome = static_cast<ntstatus>(k.read<int32_t>(irp + irp_layout::io_status));
                        }

                        k.write<uint64_t>(irp + irp_layout::io_status, status(outcome));

                        if (static_cast<uint32_t>(outcome) >= 0xC0000000)
                        {
                            k.write<uint64_t>(irp + irp_layout::io_status_information, 0);
                        }

                        k.free(scratch);

                        const auto record = k.file_objects.find(file);

                        if (kept_position && record != k.file_objects.end() && record->second.opened)
                        {
                            record->second.opened->handle.seek_to(*kept_position);
                        }

                        if (delete_pending && outcome >= 0)
                        {
                            k.write<uint8_t>(file + file_layout::delete_pending, *delete_pending);
                        }

                        k.refresh_file_object(file);

                        const auto finished = [outcome](vcpu_context& current) {
                            current.x64_cpu().reg(x86_register::rax, status(outcome));
                        };

                        if (k.complete_irp(vcpu, irp, resume, finished))
                        {
                            finished(vcpu);
                        }
                    },
                    true
                );

                c.deferred = true;

                return 0;
            }

            // FAST_IO_DISPATCH. A routine that answers FALSE has its caller send a request instead, and that is what
            // the routines for reads and writes answer here: the files have no cache (FILE_OBJECT.PrivateCacheMap is
            // empty, and the header the file system keeps says that fast I/O is not possible). The routines for locks
            // answer, as those of Ntfs do. The routines that take and give back the file's resources have nothing to
            // hold.
            uint64_t fast_io_declines(api_call&)
            {
                return 0;
            }

            // AcquireForModWrite: the answer of a file system that cannot have the file's resources without waiting.
            uint64_t fast_io_cannot_wait(api_call&)
            {
                return status(status_cant_wait);
            }

            // The handle through which the emulator answers for a file object of one of its files; none for another.
            std::optional<uint64_t> emulated_file_handle(driver_manager::impl& k, const uint64_t file)
            {
                const auto record = k.file_objects.find(file);
                return record == k.file_objects.end() || !record->second.opened ? std::nullopt : k.file_handle(file);
            }

            // FastIoQueryBasicInfo and FastIoQueryStandardInfo(FileObject, Wait, Buffer, IoStatus, DeviceObject): what
            // the system call tells of the file, and TRUE.
            template <uint32_t InformationClass, uint32_t Size>
            uint64_t fast_io_query(api_call& c)
            {
                auto& k = c.kernel;
                const auto handle = emulated_file_handle(k, c.arg(0));
                const auto function = handle ? k.find_ntdll_export("NtQueryInformationFile") : 0;

                if (!function || !c.arg(2) || !c.arg(3))
                {
                    return 0;
                }

                const std::array<uint64_t, 5> arguments{*handle, c.arg(3), c.arg(2), Size, InformationClass};

                k.call(
                    c.vcpu,
                    function,
                    arguments,
                    c.return_address(),
                    [](vcpu_context& vcpu, const uint64_t result) {
                        vcpu.x64_cpu().reg(x86_register::rax, uint64_t{static_cast<ntstatus>(result) >= 0});
                    },
                    true
                );

                c.deferred = true;

                return 0;
            }

            // FastIoQueryNetworkOpenInfo(FileObject, Wait, Buffer, IoStatus, DeviceObject): the times and attributes of
            // FILE_BASIC_INFORMATION and the sizes of FILE_STANDARD_INFORMATION, as FILE_NETWORK_OPEN_INFORMATION has
            // them.
            uint64_t fast_io_query_network_open_info(api_call& c)
            {
                constexpr uint64_t standard = fast_basic_information_size;

                auto& k = c.kernel;
                const auto handle = emulated_file_handle(k, c.arg(0));
                const auto function = handle ? k.find_ntdll_export("NtQueryInformationFile") : 0;
                const auto buffer = c.arg(2);
                const auto status_block = c.arg(3);

                if (!function || !buffer || !status_block)
                {
                    return 0;
                }

                const auto scratch = k.allocate(fast_basic_information_size + fast_standard_information_size);
                const auto resume = c.return_address();

                const auto assemble = [&k, buffer, status_block, scratch](vcpu_context& vcpu, const uint64_t result) {
                    const auto answered = static_cast<ntstatus>(result) >= 0;

                    if (answered)
                    {
                        // Four times; then the two sizes, which come first of the other structure; then the attributes.
                        std::array<std::byte, 0x20> times{};
                        k.win_emu.memory.read_memory(scratch, times.data(), times.size());
                        k.win_emu.memory.write_memory(buffer, times.data(), times.size());
                        k.write<uint64_t>(buffer + 0x20, k.read<uint64_t>(scratch + standard));
                        k.write<uint64_t>(buffer + 0x28, k.read<uint64_t>(scratch + standard + 8));
                        k.write<uint64_t>(buffer + 0x30, k.read<uint32_t>(scratch + 0x20));
                        k.write<uint64_t>(status_block, 0);
                        k.write<uint64_t>(status_block + 8, fast_network_open_information_size);
                    }

                    k.free(scratch);
                    vcpu.x64_cpu().reg(x86_register::rax, uint64_t{answered});
                };

                const std::array<uint64_t, 5> first{
                    *handle,
                    status_block,
                    scratch,
                    fast_basic_information_size,
                    file_basic_information,
                };

                k.call(
                    c.vcpu,
                    function,
                    first,
                    resume,
                    [&k, function, handle = *handle, status_block, scratch, resume, assemble](
                        vcpu_context& vcpu, const uint64_t result
                    ) {
                        if (static_cast<ntstatus>(result) < 0)
                        {
                            k.free(scratch);
                            vcpu.x64_cpu().reg(x86_register::rax, 0);

                            return;
                        }

                        const std::array<uint64_t, 5> second{
                            handle,
                            status_block,
                            scratch + standard,
                            fast_standard_information_size,
                            file_standard_information,
                        };

                        k.call(vcpu, function, second, resume, assemble, true);
                    },
                    true
                );

                c.deferred = true;

                return 0;
            }

            // The open a fast I/O routine for locks is called for; none for a file object that is not of a file of the
            // emulator, for which the routine declines.
            std::optional<request_view> fast_lock_view(driver_manager::impl& k, const uint64_t file_object)
            {
                const auto record = k.file_objects.find(file_object);
                const auto opened = record == k.file_objects.end() ? nullptr : record->second.opened;
                const auto handle = opened ? k.file_handle(file_object) : std::nullopt;

                return handle ? std::optional{request_view{.handle = *handle, .opened = opened.get()}} : std::nullopt;
            }

            // What Ntfs answers a fast I/O routine for locks that is called for a directory: the status, nothing more
            // to tell, and TRUE.
            uint64_t refuse_fast_lock(driver_manager::impl& k, const uint64_t status_block)
            {
                k.write<int32_t>(status_block, status_invalid_parameter);
                k.write<uint64_t>(status_block + 8, 0);

                return 1;
            }

            // FastIoLock(FileObject, FileOffset, Length, ProcessId, Key, FailImmediately, ExclusiveLock, IoStatus,
            // DeviceObject): the lock, or that it is refused, in the status, and TRUE. A lock that would have to wait
            // is not for this routine: it answers FALSE and its caller sends a request, which can wait.
            uint64_t fast_io_lock(api_call& c)
            {
                auto& k = c.kernel;
                const auto view = fast_lock_view(k, c.arg(0));
                const auto status_block = c.arg(7);

                if (!view || !c.arg(1) || !c.arg(2) || !status_block)
                {
                    return 0;
                }

                if (view->opened->is_directory())
                {
                    return refuse_fast_lock(k, status_block);
                }

                const byte_range_locks::owner who{
                    .file = k.win_emu.process.reference_of(make_handle(view->handle)),
                    .process = lock_process(k, c.arg(3)),
                    .key = static_cast<uint32_t>(c.arg(4)),
                };

                const byte_range_locks::range where{
                    .offset = k.read<uint64_t>(c.arg(1)),
                    .length = k.read<uint64_t>(c.arg(2)),
                };

                const auto result = static_cast<ntstatus>(byte_range_locks::lock(
                    c.win_emu.process,
                    view->opened->handle.path().u16string(),
                    who,
                    where,
                    static_cast<uint8_t>(c.arg(6)) != 0
                ));

                if (result == status_lock_not_granted && static_cast<uint8_t>(c.arg(5)) == 0)
                {
                    return 0;
                }

                k.write<int32_t>(status_block, result);

                return 1;
            }

            // FastIoUnlockSingle(FileObject, FileOffset, Length, ProcessId, Key, IoStatus, DeviceObject).
            uint64_t fast_io_unlock_single(api_call& c)
            {
                auto& k = c.kernel;
                const auto view = fast_lock_view(k, c.arg(0));
                const auto status_block = c.arg(5);

                if (!view || !c.arg(1) || !c.arg(2) || !status_block)
                {
                    return 0;
                }

                if (view->opened->is_directory())
                {
                    return refuse_fast_lock(k, status_block);
                }

                const byte_range_locks::owner who{
                    .file = k.win_emu.process.reference_of(make_handle(view->handle)),
                    .process = lock_process(k, c.arg(3)),
                    .key = static_cast<uint32_t>(c.arg(4)),
                };

                const byte_range_locks::range where{
                    .offset = k.read<uint64_t>(c.arg(1)),
                    .length = k.read<uint64_t>(c.arg(2)),
                };

                const auto result = byte_range_locks::unlock(
                    c.win_emu.process, view->opened->handle.path().u16string(), who, where
                );

                k.write<int32_t>(status_block, static_cast<ntstatus>(result));
                k.write<uint64_t>(status_block + 8, 0);

                return answer_after_unlock(c, {}, std::nullopt, 1);
            }

            // FastIoUnlockAll(FileObject, ProcessId, IoStatus, DeviceObject) and FastIoUnlockAllByKey(FileObject,
            // ProcessId, Key, IoStatus, DeviceObject).
            template <bool WithKey>
            uint64_t fast_io_unlock_all(api_call& c)
            {
                auto& k = c.kernel;
                const auto view = fast_lock_view(k, c.arg(0));
                const auto status_block = c.arg(WithKey ? 3 : 2);

                if (!view || !status_block)
                {
                    return 0;
                }

                if (view->opened->is_directory())
                {
                    return refuse_fast_lock(k, status_block);
                }

                const byte_range_locks::owner who{
                    .file = k.win_emu.process.reference_of(make_handle(view->handle)),
                    .process = lock_process(k, c.arg(1)),
                    .key = WithKey ? static_cast<uint32_t>(c.arg(2)) : 0,
                };

                const auto result = byte_range_locks::unlock_all(
                    c.win_emu.process, view->opened->handle.path().u16string(), who, WithKey
                );

                k.write<int32_t>(status_block, static_cast<ntstatus>(result));
                k.write<uint64_t>(status_block + 8, 0);

                return answer_after_unlock(c, withdraw_waiting_locks(c, who, WithKey), std::nullopt, 1);
            }

            // The routine the emulator has for a routine of a driver's FAST_IO_DISPATCH. The file system answers the
            // queries about a file and the locks of its ranges; every other routine declines.
            api_function fast_io_function(const bool file_system, const std::string_view name)
            {
                if (name == "AcquireForModWrite")
                {
                    return fast_io_cannot_wait;
                }

                if (!file_system)
                {
                    return fast_io_declines;
                }

                if (name == "FastIoQueryBasicInfo")
                {
                    return fast_io_query<file_basic_information, fast_basic_information_size>;
                }

                if (name == "FastIoQueryStandardInfo")
                {
                    return fast_io_query<file_standard_information, fast_standard_information_size>;
                }

                if (name == "FastIoLock")
                {
                    return fast_io_lock;
                }

                if (name == "FastIoUnlockSingle")
                {
                    return fast_io_unlock_single;
                }

                if (name == "FastIoUnlockAll")
                {
                    return fast_io_unlock_all<false>;
                }

                if (name == "FastIoUnlockAllByKey")
                {
                    return fast_io_unlock_all<true>;
                }

                return name == "FastIoQueryNetworkOpenInfo" ? fast_io_query_network_open_info : fast_io_declines;
            }

            // ObfReferenceObject and its relatives: the count of a file object is kept, because the file stays open
            // for as long as a driver holds its object. The other objects stay for good.
            uint64_t obf_reference_object(api_call& c)
            {
                auto& k = c.kernel;
                k.reference_file_object(c.arg(0));

                return k.file_objects.contains(c.arg(0)) ? k.read<uint64_t>(c.arg(0) - object_header_layout::size) : 1;
            }

            uint64_t ob_reference_object_by_pointer(api_call& c)
            {
                c.kernel.reference_file_object(c.arg(0));
                return status(status_success);
            }

            uint64_t obf_dereference_object(api_call& c)
            {
                auto& k = c.kernel;
                const auto object = c.arg(0);

                if (!k.file_objects.contains(object))
                {
                    return 0;
                }

                const auto count = k.read<uint64_t>(object - object_header_layout::size);

                k.dereference_file_object(object);

                return count ? count - 1 : 0;
            }
        }

        std::vector<api_definition> file_api_definitions()
        {
            const auto nt = [](const std::string_view name, const api_function function) {
                return api_definition{.module = "ntoskrnl.exe", .name = name, .function = function};
            };

            std::vector<api_definition> definitions{
                api_definition{
                    .module = "ntoskrnl.exe",
                    .name = lock_cancel_routine,
                    .function = cancel_lock_request,
                    .internal = true,
                },
                nt("IoGetRelatedDeviceObject", io_get_related_device_object),
                nt("IoGetBaseFileSystemDeviceObject", io_get_base_file_system_device_object),
                nt("IoGetDiskDeviceObject", io_get_disk_device_object),
                nt("IoVolumeDeviceToDosName", io_volume_device_to_dos_name),
                nt("IoQueryFileDosDeviceName", io_query_file_dos_device_name),
                nt("ObQueryNameString", ob_query_name_string),
                nt("PsReferenceProcessFilePointer", ps_reference_process_file_pointer),
                nt("SeLocateProcessImageName", se_locate_process_image_name),
                nt("FsRtlGetFileSize", fs_rtl_get_file_size),
                nt("ObfReferenceObject", obf_reference_object),
                nt("ObfReferenceObjectWithTag", obf_reference_object),
                nt("ObReferenceObjectByPointer", ob_reference_object_by_pointer),
                nt("ObReferenceObjectByPointerWithTag", ob_reference_object_by_pointer),
                nt("ObfDereferenceObject", obf_dereference_object),
                nt("ObfDereferenceObjectWithTag", obf_dereference_object),
                nt("ObDereferenceObjectDeferDelete", obf_dereference_object),
                nt("ObDereferenceObjectDeferDeleteWithTag", obf_dereference_object),
            };

            for (const auto& driver : system_population::system_drivers)
            {
                const auto file_system = driver.name == file_system_driver;

                definitions.push_back(
                    api_definition{
                        .module = driver.module,
                        .name = driver_dispatch_name,
                        .function = file_system ? file_system_dispatch : refuse_request,
                        .internal = true,
                    }
                );

                for (size_t i = 0; i < driver.fast_routines.size(); ++i)
                {
                    if (driver.fast_routines.at(i) == system_population::fast_io_routine::own)
                    {
                        const auto name = fast_io_names.at(i);

                        definitions.push_back(
                            api_definition{
                                .module = driver.module,
                                .name = name,
                                .function = fast_io_function(file_system, name),
                                .internal = true,
                            }
                        );
                    }
                }
            }

            return definitions;
        }
    }
}
