#include "../std_include.hpp"
#include "kernel_internal.hpp"

#include "../syscalls/syscall_utils.hpp"

// What drivers ask the kernel to tell them, and how they leave: the routines for the creation of processes and threads
// and for the loading of images (PsSetCreateProcessNotifyRoutine and its relatives), and NtUnloadDriver.
namespace sogen
{
    namespace
    {
        // The kernel keeps 64 routines of a kind.
        constexpr size_t maximum_routines = 64;

        constexpr kernel::ntstatus status_access_denied = static_cast<kernel::ntstatus>(0xC0000022);

        // IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY, which the linker sets for /INTEGRITYCHECK.
        constexpr uint16_t force_integrity = 0x80;

        bool is_process_kind(const driver_manager::impl::notify_kind kind)
        {
            return kind == driver_manager::impl::notify_kind::process
                || kind == driver_manager::impl::notify_kind::process_extended;
        }
    }

    const driver_manager::impl::driver_record* driver_manager::impl::find_driver_of(const uint64_t address) const
    {
        for (const auto& driver : this->drivers)
        {
            if (driver.module && address >= driver.module->image_base
                && address - driver.module->image_base < driver.module->size_of_image)
            {
                return &driver;
            }
        }

        return nullptr;
    }

    int32_t driver_manager::impl::add_notify_routine(
        const notify_kind kind,
        const uint64_t routine,
        const bool needs_integrity_check
    )
    {
        if (needs_integrity_check)
        {
            // The extended routines are for images that are signed to be checked on every load. The kernel finds the
            // image the routine is in and looks at its header (MmVerifyCallbackFunctionCheckFlags).
            const auto* driver = this->find_driver_of(routine);

            const auto characteristics = driver
                ? this->read<uint16_t>(
                      driver->module->image_base + this->read<uint32_t>(driver->module->image_base + 0x3C) + 0x18 + 70
                  )
                : uint16_t{0};

            if (!(characteristics & force_integrity))
            {
                return status_access_denied;
            }
        }

        const auto same_family = [&](const notify_routine& entry) {
            return is_process_kind(kind) ? is_process_kind(entry.kind) : entry.kind == kind;
        };

        // A routine is told of processes once. One for threads or images may be there several times.
        if (is_process_kind(kind) && std::ranges::any_of(this->notify_routines, [&](const notify_routine& entry) {
                return same_family(entry) && entry.routine == routine;
            }))
        {
            return kernel::status_invalid_parameter;
        }

        if (static_cast<size_t>(std::ranges::count_if(this->notify_routines, same_family)) >= maximum_routines)
        {
            return is_process_kind(kind) ? kernel::status_invalid_parameter : kernel::status_insufficient_resources;
        }

        this->notify_routines.push_back({.routine = routine, .kind = kind});

        return kernel::status_success;
    }

    int32_t driver_manager::impl::remove_notify_routine(
        const bool process,
        const notify_kind kind,
        const uint64_t routine
    )
    {
        const auto entry = std::ranges::find_if(this->notify_routines, [&](const notify_routine& candidate) {
            return candidate.routine == routine && (process ? is_process_kind(candidate.kind) : candidate.kind == kind);
        });

        if (entry == this->notify_routines.end())
        {
            return kernel::status_procedure_not_found;
        }

        this->notify_routines.erase(entry);

        return kernel::status_success;
    }

    void driver_manager::impl::queue_thread_notifications(const uint32_t thread_id, const bool created)
    {
        for (const auto& entry : this->notify_routines)
        {
            if (entry.kind == notify_kind::thread)
            {
                this->pending_notifications.push_back({
                    .routine = entry.routine,
                    .arguments = {this->win_emu.process.process_id, thread_id, created ? uint64_t{1} : uint64_t{0}},
                });
            }
        }
    }

    void driver_manager::impl::queue_image_notifications(
        const std::u16string_view path,
        const uint64_t base,
        const uint64_t size
    )
    {
        using layout = kernel::image_info_layout;

        for (const auto& entry : this->notify_routines)
        {
            if (entry.kind != notify_kind::image)
            {
                continue;
            }

            // Each routine gets the name and the description for itself: it may keep neither.
            const auto name = this->allocate_unicode_string(path);
            const auto info = this->allocate(layout::size);

            this->write<uint64_t>(info + layout::extended_size, layout::size);
            this->write<uint32_t>(info + layout::properties, layout::user_image_properties);
            this->write<uint64_t>(info + layout::image_base, base);
            this->write<uint64_t>(info + layout::image_size, size);

            this->pending_notifications.push_back({
                .routine = entry.routine,
                .arguments = {name, this->win_emu.process.process_id, info + layout::info},
                .allocations = {name, info},
            });
        }
    }

    void driver_manager::impl::queue_process_notifications(const process_event& event)
    {
        using layout = kernel::ps_create_notify_info_layout;

        for (const auto& entry : this->notify_routines)
        {
            if (entry.kind == notify_kind::process)
            {
                this->pending_notifications.push_back({
                    .routine = entry.routine,
                    .arguments = {event.parent_id, event.process_id, event.created ? uint64_t{1} : uint64_t{0}},
                });

                continue;
            }

            if (entry.kind != notify_kind::process_extended)
            {
                continue;
            }

            notification pending{.routine = entry.routine};
            uint64_t info{};

            if (event.created)
            {
                // PS_CREATE_NOTIFY_INFO. A routine may refuse the process through CreationStatus; the process is
                // there already when it is asked, so a refusal is only noted.
                const auto image = this->allocate_unicode_string(event.image);
                const auto command_line = this->allocate_unicode_string(event.command_line);

                info = this->allocate(layout::size);

                this->write<uint64_t>(info + layout::size_field, layout::size);
                this->write<uint64_t>(info + layout::parent_process_id, event.parent_id);
                this->write<uint64_t>(info + layout::creating_process_id, this->win_emu.process.process_id);
                this->write<uint64_t>(info + layout::creating_thread_id, event.creating_thread_id);
                this->write<uint64_t>(info + layout::image_file_name, image);
                this->write<uint64_t>(info + layout::command_line, command_line);

                pending.allocations = {image, command_line, info};
            }

            pending.arguments = {event.process, event.process_id, info};
            this->pending_notifications.push_back(std::move(pending));
        }
    }

    void driver_manager::impl::run_notifications(
        vcpu_context& vcpu,
        const uint64_t resume_address,
        const bool trap_level
    )
    {
        if (this->pending_notifications.empty())
        {
            return;
        }

        auto pending = std::move(this->pending_notifications.front());

        this->pending_notifications.pop_front();

        this->log().info("Calling the notification routine at 0x%" PRIx64 "\n", pending.routine);

        this->call(
            vcpu,
            pending.routine,
            pending.arguments,
            resume_address,
            [this,
             allocations = std::move(pending.allocations),
             on_return = std::move(pending.on_return),
             resume_address](vcpu_context& current, const uint64_t result) {
                if (on_return)
                {
                    on_return(result);
                }

                for (const auto allocation : allocations)
                {
                    this->free(allocation);
                }

                // The next routine runs from the return of this one, which is a trap.
                this->run_notifications(current, resume_address, true);
            },
            trap_level,
            0
        );
    }

    void driver_manager::impl::forget_routines_of(const uint64_t image_base, const uint64_t image_size)
    {
        const auto inside = [&](const uint64_t routine) {
            return routine >= image_base && routine - image_base < image_size;
        };

        std::erase_if(this->notify_routines, [&](const notify_routine& entry) { return inside(entry.routine); });

        std::erase_if(this->object_callbacks, [&](const object_callback& entry) {
            return inside(entry.pre) || inside(entry.post);
        });

        std::erase_if(this->registry_callbacks, [&](const registry_callback& entry) { return inside(entry.routine); });

        for (auto entry = this->pending_notifications.begin(); entry != this->pending_notifications.end();)
        {
            if (!inside(entry->routine))
            {
                ++entry;
                continue;
            }

            for (const auto allocation : entry->allocations)
            {
                this->free(allocation);
            }

            entry = this->pending_notifications.erase(entry);
        }
    }

    void driver_manager::impl::finish_unload(const std::u16string& service_name)
    {
        const auto driver = std::ranges::find_if(this->drivers, [&](const driver_record& record) {
            return record.service_name == service_name;
        });

        if (driver == this->drivers.end())
        {
            return;
        }

        // What the driver left behind goes with it: a device it did not delete, the links to it, and the routines
        // it did not take back, which would otherwise be called in memory that is gone.
        for (auto device = this->devices.begin(); device != this->devices.end();)
        {
            if (device->second.driver_object != driver->driver_object)
            {
                ++device;
                continue;
            }

            const auto name = device->second.name;
            std::erase_if(this->symbolic_links, [&](const auto& link) { return !name.empty() && link.second == name; });
            this->devices_by_name.erase(name);
            device = this->devices.erase(device);
        }

        const auto image_base = driver->module->image_base;
        const auto image_size = driver->module->size_of_image;

        this->forget_routines_of(image_base, image_size);

        for (auto extension = this->driver_extensions.begin(); extension != this->driver_extensions.end();)
        {
            if (extension->first.first != driver->driver_object)
            {
                ++extension;
                continue;
            }

            this->free(extension->second);
            extension = this->driver_extensions.erase(extension);
        }

        this->log().info("Driver %s unloaded\n", driver->name.c_str());

        const auto driver_object = driver->driver_object;
        const auto registry_path = driver->registry_path;

        this->drivers.erase(driver);

        this->update_module_list();
        this->win_emu.mod_manager.unmap(image_base, &this->kernel_memory());
        this->free(driver_object);
        this->free(registry_path);
    }

    bool driver_manager::is_system_thread(const uint32_t thread_id) const
    {
        return this->impl_->kernel_threads.contains(thread_id);
    }

    std::vector<uint32_t> driver_manager::system_thread_ids() const
    {
        const auto& k = *this->impl_;
        std::vector<uint32_t> ids{};

        for (const auto& [id, record] : k.thread_records)
        {
            if (record.process == k.system_process && !record.ended)
            {
                ids.push_back(id);
            }
        }

        std::ranges::sort(ids);

        return ids;
    }

    void driver_manager::fire_due_timers()
    {
        auto& k = *this->impl_;

        if (!k.is_setup || k.timers.empty())
        {
            return;
        }

        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        kernel::fire_due_timers(k);
    }

    std::optional<std::chrono::steady_clock::time_point> driver_manager::next_timer_due() const
    {
        // A timer is due at an interrupt time, which is the clock's time in units of 100 ns.
        const auto& k = *this->impl_;
        std::optional<uint64_t> next{};

        for (const auto& timer : k.timers | std::views::values)
        {
            next = next ? std::min(*next, timer.due) : timer.due;
        }

        if (!next)
        {
            return std::nullopt;
        }

        return kernel::time_of_interrupt_time(*next);
    }

    bool driver_manager::has_notifications() const
    {
        return !this->impl_->pending_notifications.empty();
    }

    void driver_manager::run_notifications(vcpu_context& vcpu, const uint64_t resume_address)
    {
        auto& k = *this->impl_;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        k.run_notifications(vcpu, resume_address, true);
    }

    void driver_manager::on_thread_created(const uint32_t thread_id)
    {
        auto& k = *this->impl_;

        if (!k.is_setup)
        {
            return;
        }

        // The thread has its id in the kernel's table whether or not anyone asked to be told of it.
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        k.refresh_cid_table();

        if (!k.notify_routines.empty())
        {
            k.queue_thread_notifications(thread_id, true);
        }
    }

    void driver_manager::on_image_mapped(const std::u16string_view path, const uint64_t base, const uint64_t size)
    {
        auto& k = *this->impl_;

        if (k.notify_routines.empty())
        {
            return;
        }

        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        k.queue_image_notifications(path, base, size);
    }

    void driver_manager::on_process_created(
        const uint32_t process_id,
        const uint32_t first_thread_id,
        const uint32_t creating_thread_id,
        const std::u16string_view image,
        const std::u16string_view command_line
    )
    {
        auto& k = *this->impl_;

        if (!k.is_setup)
        {
            return;
        }

        // The child is in the kernel's list of processes whether or not anyone asked to be told.
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};
        const auto separator = image.find_last_of(u'\\');

        const auto process = k.create_process_object({
            .id = process_id,
            .parent_id = k.win_emu.process.process_id,
            .image_name = u16_to_u8(separator == std::u16string_view::npos ? image : image.substr(separator + 1)),
            .peb = 0x1000000 + uint64_t{process_id} * 0x1000,
            .image_base = 0x00007FF600000000ULL + (uint64_t{process_id} << 16),
            .directory_table_base = kernel_space::directory_table_base(process_id),
            .create_time = k.read<uint64_t>(kernel::kuser_shared_data + 0x14),
        });

        if (first_thread_id)
        {
            k.create_foreign_thread(process, first_thread_id, false, kernel::wait_user_request);
        }

        k.refresh_cid_table();

        k.queue_process_notifications({
            .process = process,
            .process_id = process_id,
            .parent_id = k.win_emu.process.process_id,
            .creating_thread_id = creating_thread_id,
            .created = true,
            .image = std::u16string{image},
            .command_line = std::u16string{command_line},
        });
    }

    bool driver_manager::begin_thread_exit(const syscall_context& c)
    {
        auto& k = *this->impl_;
        const auto thread_id = c.vcpu.thread().id;

        if (k.notify_routines.empty() || k.kernel_threads.contains(thread_id) || k.in_kernel(thread_id)
            || !k.ended_threads.insert(thread_id).second)
        {
            return false;
        }

        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        k.queue_thread_notifications(thread_id, false);

        if (k.pending_notifications.empty())
        {
            return false;
        }

        // The routines run now, and the thread makes the system call that ends it again once they are done.
        const auto address = c.emu.read_instruction_pointer();

        c.write_status = false;
        c.vcpu.thread().retriggered_syscall_ip = address;
        k.run_notifications(c.vcpu, address, false);

        return true;
    }

    bool driver_manager::begin_process_exit(const syscall_context& c)
    {
        auto& k = *this->impl_;
        const auto thread_id = c.vcpu.thread().id;

        if (k.notify_routines.empty() || k.process_end_notified || k.in_kernel(thread_id))
        {
            return false;
        }

        k.process_end_notified = true;

        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        k.write<uint32_t>(
            k.current_process + kernel::eprocess_layout::flags,
            kernel::eprocess_layout::flags_running | kernel::eprocess_layout::flag_exiting
        );

        // The last thread of the process ends, and the process with it.
        if (!k.kernel_threads.contains(thread_id) && k.ended_threads.insert(thread_id).second)
        {
            k.queue_thread_notifications(thread_id, false);
        }

        k.queue_process_notifications({
            .process = k.current_process,
            .process_id = k.win_emu.process.process_id,
            .parent_id =
                k.read<uint64_t>(k.current_process + kernel::eprocess_layout::inherited_from_unique_process_id),
            .created = false,
        });

        if (k.pending_notifications.empty())
        {
            return false;
        }

        const auto address = c.emu.read_instruction_pointer();

        c.write_status = false;
        c.vcpu.thread().retriggered_syscall_ip = address;
        k.run_notifications(c.vcpu, address, false);

        return true;
    }

    int32_t driver_manager::unload_driver_service(const syscall_context& c, const std::u16string_view service_key)
    {
        constexpr auto to_lower = [](std::u16string text) {
            std::ranges::transform(text, text.begin(), [](const char16_t ch) {
                return ch >= u'A' && ch <= u'Z' ? static_cast<char16_t>(ch + 32) : ch;
            });

            return text;
        };

        auto& k = *this->impl_;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        const auto separator = service_key.find_last_of(u'\\');

        const auto service_name = to_lower(
            std::u16string{separator == std::u16string_view::npos ? service_key : service_key.substr(separator + 1)}
        );

        const auto driver = std::ranges::find_if(k.drivers, [&](const impl::driver_record& record) {
            return to_lower(record.service_name) == service_name;
        });

        if (driver == k.drivers.end())
        {
            return kernel::status_object_name_not_found;
        }

        // A driver without an unload routine stays, as does one that is still starting.
        const auto unload = k.read<uint64_t>(driver->driver_object + kernel::driver_object_layout::driver_unload);

        if (!unload || !driver->entry_status || k.in_kernel(c.vcpu.thread().id))
        {
            return kernel::status_invalid_device_request;
        }

        // Nor is a plug and play driver unloaded this way. Windows unloads a driver that has an AddDevice routine when
        // the plug and play manager has removed its devices, and answers the system call with this status.
        const auto extension = k.read<uint64_t>(driver->driver_object + kernel::driver_object_layout::driver_extension);

        if (extension && k.read<uint64_t>(extension + kernel::driver_extension_layout::add_device))
        {
            return kernel::status_invalid_device_request;
        }

        const auto finish = [&k, name = driver->service_name](vcpu_context& current, uint64_t) {
            k.finish_unload(name);
            k.win_emu.abi().return_value(current.cpu, static_cast<uint64_t>(kernel::status_success));
        };

        const auto resume_address = c.emu.read_instruction_pointer() + 2;
        const auto driver_object = driver->driver_object;
        const auto* mod = driver->module;

        // The driver's own routine runs first, which deletes its devices. Then the unwind data that was registered
        // with ntdll when the driver started is taken back.
        const auto nt_headers = mod->image_base + k.read<uint32_t>(mod->image_base + 0x3C);
        const auto pdata_rva = k.read<uint32_t>(nt_headers + 0x18 + 112 + 3 * 8);
        const auto delete_function_table = k.find_ntdll_export("RtlDeleteFunctionTable");

        c.write_status = false;

        if (pdata_rva && delete_function_table)
        {
            const std::array unload_arguments{driver_object};
            const std::array table_arguments{mod->image_base + pdata_rva};

            k.call(
                c.vcpu,
                unload,
                unload_arguments,
                resume_address,
                [&k, delete_function_table, table_arguments, resume_address, finish](vcpu_context& current, uint64_t) {
                    k.call(current, delete_function_table, table_arguments, resume_address, finish, true, 0);
                },
                false,
                0
            );
        }
        else
        {
            const std::array unload_arguments{driver_object};
            k.call(c.vcpu, unload, unload_arguments, resume_address, finish, false, 0);
        }

        return kernel::status_pending;
    }
} // namespace sogen
