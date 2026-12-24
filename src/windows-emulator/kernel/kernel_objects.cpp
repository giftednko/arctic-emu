#include "../std_include.hpp"
#include "kernel_internal.hpp"

#include "../system_population.hpp"

// The processes, the threads and the modules as the kernel's own structures have them: EPROCESS objects in the list of
// active processes, ETHREAD objects, and the entries of PsLoadedModuleList. Drivers read these without asking.
namespace sogen
{
    namespace
    {
        // The page directory of the System process is where every Windows 10 and 11 has it.
        constexpr uint64_t system_directory_table_base = 0x1AD000;

        // The System process is protected as a part of Windows itself (PS_PROTECTED_SYSTEM).
        constexpr uint8_t system_signature_level = 0x1E;
        constexpr uint8_t system_section_signature_level = 0x1C;
        constexpr uint8_t system_protection = 0x72;

        constexpr uint32_t kldr_flags = 0x49104000;

        std::string narrow_name(const std::u16string_view name)
        {
            return u16_to_u8(name);
        }

        std::u16string base_name(const std::u16string_view path)
        {
            const auto separator = path.find_last_of(u'\\');
            return std::u16string{separator == std::u16string_view::npos ? path : path.substr(separator + 1)};
        }
    }

    void driver_manager::impl::initialize_list(const uint64_t head)
    {
        this->write<uint64_t>(head, head);
        this->write<uint64_t>(head + 8, head);
    }

    void driver_manager::impl::insert_tail(const uint64_t head, const uint64_t entry)
    {
        const auto last = this->read<uint64_t>(head + 8);

        this->write<uint64_t>(entry, head);
        this->write<uint64_t>(entry + 8, last);
        this->write<uint64_t>(last, entry);
        this->write<uint64_t>(head + 8, entry);
    }

    void driver_manager::impl::remove_entry(const uint64_t entry)
    {
        const auto next = this->read<uint64_t>(entry);
        const auto previous = this->read<uint64_t>(entry + 8);

        this->write<uint64_t>(previous, next);
        this->write<uint64_t>(next + 8, previous);
    }

    uint64_t driver_manager::impl::create_process_object(const process_description& description)
    {
        using layout = kernel::eprocess_layout;

        const auto object = this->allocate_object(layout::size, u"Process");
        this->write<uint8_t>(object + layout::dispatcher_type, kernel::dispatcher_process);

        this->initialize_list(object + layout::wait_list_head);
        this->initialize_list(object + layout::profile_list_head);
        this->initialize_list(object + layout::kernel_thread_list_head);
        this->initialize_list(object + layout::thread_list_head);

        this->write<uint64_t>(object + layout::directory_table_base, description.directory_table_base);
        this->write<int8_t>(object + layout::base_priority, kernel::normal_base_priority);
        this->register_directory(description.directory_table_base);

        this->write<uint64_t>(object + layout::unique_process_id, description.id);
        this->write<uint64_t>(object + layout::inherited_from_unique_process_id, description.parent_id);
        this->write<uint32_t>(object + layout::flags, layout::flags_running);
        this->write<uint64_t>(object + layout::create_time, description.create_time);
        this->write<uint64_t>(object + layout::section_base_address, description.image_base);
        this->write<uint64_t>(object + layout::peb, description.peb);
        this->write<int32_t>(object + layout::exit_status, kernel::status_pending);

        // The token is an EX_FAST_REF: the pointer, with the references it holds in advance in its low bits.
        this->write<uint64_t>(object + layout::token, this->allocate_object(0x100, u"Token") | 0xF);
        this->write<uint64_t>(object + layout::object_table, this->allocate(0x80));

        if (description.is_system)
        {
            this->write<uint8_t>(object + layout::signature_level, system_signature_level);
            this->write<uint8_t>(object + layout::section_signature_level, system_section_signature_level);
            this->write<uint8_t>(object + layout::protection, system_protection);
        }

        // ImageFileName has room for 15 characters, the last of which stays zero.
        const auto name = description.image_name.substr(0, 14);
        this->win_emu.memory.write_memory(object + layout::image_file_name, name.data(), name.size());

        this->insert_tail(this->active_process_head, object + layout::active_process_links);
        this->process_objects[description.id] = object;

        return object;
    }

    void driver_manager::impl::create_process_objects()
    {
        // PsActiveProcessHead, the variable the kernel's debugger data block names (kernel_debugger.cpp).
        this->active_process_head = this->debugger_data_field(kernel::debugger_data_layout::ps_active_process_head);

        if (!this->active_process_head)
        {
            this->active_process_head = this->allocate(kernel::eprocess_layout::size)
                + kernel::eprocess_layout::active_process_links;
        }

        this->initialize_list(this->active_process_head);

        const auto populated = this->win_emu.shows_populated_system();
        const auto own_id = this->win_emu.process.process_id;
        const auto boot_time = this->win_emu.boot_time();

        this->system_process = this->create_process_object({
            .id = 4,
            .image_name = "System",
            .directory_table_base = system_directory_table_base,
            .create_time = boot_time,
            .is_system = true,
        });

        if (populated)
        {
            for (const auto& thread : system_population::threads_of(4))
            {
                this->create_foreign_thread(
                    this->system_process,
                    thread.id,
                    true,
                    system_population::wait_reason_of(system_population::processes.at(1), thread),
                    system_population::keeps_its_stack(thread)
                );
            }

            for (const auto& process : system_population::processes)
            {
                if (process.id == 0 || process.id == 4 || process.id == own_id)
                {
                    continue;
                }

                // A process of the kernel's own has no part in user mode: no PEB and no image.
                const auto is_kernel = system_population::is_kernel_process(process);

                const auto object = this->create_process_object({
                    .id = process.id,
                    .parent_id = process.parent_id,
                    .image_name = narrow_name(process.name),
                    .peb = is_kernel ? 0 : 0x1000000 + uint64_t{process.id} * 0x1000,
                    .image_base = is_kernel ? 0 : 0x00007FF600000000ULL + (uint64_t{process.id} << 16),
                    .directory_table_base = kernel_space::directory_table_base(process.id),
                    .create_time = this->win_emu.process_create_time(process.id),
                });

                for (const auto& thread : system_population::threads_of(process.id))
                {
                    this->create_foreign_thread(
                        object, thread.id, is_kernel, system_population::wait_reason_of(process, thread)
                    );
                }
            }
        }

        const auto* executable = this->win_emu.mod_manager.executable;

        this->current_process = this->create_process_object({
            .id = own_id,
            .parent_id = populated ? system_population::shell_process_id : 0,
            .image_name = executable ? executable->name : std::string{},
            .peb = this->win_emu.process.peb64.value(),
            .image_base = executable ? executable->image_base : 0,
            .directory_table_base = kernel_space::directory_table_base(own_id),
            .create_time = this->win_emu.process_create_time(),
        });
    }

    uint64_t driver_manager::impl::thread_object(const uint32_t thread_id)
    {
        if (const auto entry = this->thread_records.find(thread_id); entry != this->thread_records.end())
        {
            return entry->second.object;
        }

        const auto system = this->system_threads.find(thread_id);
        const auto is_system = system != this->system_threads.end();
        const auto process = is_system && !system->second.of_program ? this->system_process : this->current_process;

        uint64_t teb{};
        uint64_t user_start{};

        if (const auto handle_entry = this->win_emu.process.thread_handles_by_id.find(thread_id);
            handle_entry != this->win_emu.process.thread_handles_by_id.end())
        {
            const auto* thread = this->win_emu.process.threads.get(handle_entry->second);

            if (thread && thread->teb64)
            {
                teb = thread->teb64->value();
            }

            user_start = thread ? thread->start_address : 0;
        }

        // A thread of the kernel begins at the routine it was created for, and that is all its object says of where
        // it began. A thread of a program begins in ntdll, which then calls the routine the program named.
        const auto kernel_start = is_system && system->second.start ? system->second.start : this->worker_thread_start;

        const auto object = this->create_thread_object({
            .id = thread_id,
            .process = process,
            .stack_top = this->kernel_stack_top(thread_id),
            // A thread of the kernel's own has no user part.
            .teb = is_system ? 0 : teb,
            // The system time of the shared data page.
            .create_time = this->read<uint64_t>(kernel::kuser_shared_data + 0x14),
            .start_address = is_system ? kernel_start : this->win_emu.process.rtl_user_thread_start,
            .win32_start_address = is_system ? kernel_start : user_start,
            .is_system = is_system,
            .stack_in_memory = true,
        });

        this->thread_records.emplace(thread_id, thread_record{.object = object, .process = process});

        return object;
    }

    uint64_t driver_manager::impl::create_thread_object(const thread_description& description)
    {
        using layout = kernel::ethread_layout;
        using process_layout = kernel::eprocess_layout;

        const auto object = this->allocate_object(layout::size, u"Thread");
        const auto process = description.process;
        const auto stack_top = description.stack_top;

        this->write<uint8_t>(object + layout::dispatcher_type, kernel::dispatcher_thread);
        this->initialize_list(object + layout::wait_list_head);

        this->write<uint64_t>(object + layout::initial_stack, stack_top);
        this->write<uint64_t>(object + layout::stack_base, stack_top);
        this->write<uint64_t>(object + layout::stack_limit, stack_top - kernel_space::stack_size);
        this->write<uint64_t>(object + layout::kernel_stack, stack_top - 0x200);
        this->write<uint32_t>(object + layout::misc_flags, description.is_system ? layout::misc_flag_system_thread : 0);

        this->write<uint32_t>(
            object + layout::thread_flags,
            description.stack_in_memory ? layout::thread_flag_kernel_stack_resident
                                        : layout::thread_flag_stack_count_decremented
        );

        this->write<int8_t>(object + layout::priority, kernel::normal_base_priority);
        this->write<int8_t>(object + layout::base_priority, kernel::normal_base_priority);

        this->initialize_list(object + layout::apc_list_head);
        this->initialize_list(object + layout::apc_list_head + 16);

        this->write<uint64_t>(object + layout::apc_state_process, process);
        this->write<uint64_t>(object + layout::teb, description.teb);
        this->write<uint64_t>(object + layout::process, process);
        this->write<uint8_t>(object + layout::previous_mode, description.is_system ? 0 : 1);

        this->write<uint64_t>(object + layout::create_time, description.create_time);
        this->write<uint64_t>(object + layout::start_address, description.start_address);
        this->write<uint64_t>(object + layout::win32_start_address, description.win32_start_address);

        this->write<uint64_t>(
            object + layout::unique_process, this->read<uint64_t>(process + process_layout::unique_process_id)
        );

        this->write<uint64_t>(object + layout::unique_thread, description.id);
        this->write<uint32_t>(object + layout::cross_thread_flags, layout::cross_flag_inserted);
        this->write<int32_t>(object + layout::exit_status, kernel::status_pending);

        // What PspInsertThread and KeStartThread do: the thread goes to the end of both lists of its process, and
        // the process counts one thread more.
        this->insert_tail(process + process_layout::thread_list_head, object + layout::thread_list_entry);
        this->insert_tail(process + process_layout::kernel_thread_list_head, object + layout::kernel_thread_list_entry);

        const auto active = this->read<uint32_t>(process + process_layout::active_threads) + 1;
        this->write<uint32_t>(process + process_layout::active_threads, active);

        if (active > this->read<uint32_t>(process + process_layout::active_threads_high_watermark))
        {
            this->write<uint32_t>(process + process_layout::active_threads_high_watermark, active);
        }

        this->write<uint32_t>(
            process + process_layout::flags4,
            this->read<uint32_t>(process + process_layout::flags4) | process_layout::flag4_thread_was_active
        );

        this->count_stack(process, description.stack_in_memory ? 1 : 0);

        return object;
    }

    void driver_manager::impl::create_foreign_thread(
        const uint64_t process,
        const uint64_t id,
        const bool is_system,
        const uint8_t wait_reason,
        const bool keeps_stack
    )
    {
        // Windows takes the stack of a thread that waits for long in user mode out of memory, and says so in the
        // thread: the addresses stay the thread's, with nothing there. A thread that waits in the kernel keeps its
        // stack.
        const auto start = is_system ? this->worker_thread_start : this->win_emu.process.rtl_user_thread_start;

        const auto object = this->create_thread_object({
            .id = id,
            .process = process,
            .stack_top = keeps_stack ? this->map_kernel_stack() : this->reserve_kernel_stack(),
            .create_time = this->read<uint64_t>(process + kernel::eprocess_layout::create_time),
            .start_address = start,
            .win32_start_address = is_system ? start : 0,
            .is_system = is_system,
            .stack_in_memory = keeps_stack,
        });

        this->write_thread_condition(
            object,
            {
                .state = kernel::thread_state_waiting,
                .wait_reason = wait_reason,
                .wait_mode = static_cast<int8_t>(keeps_stack ? 0 : 1),
            },
            false
        );

        this->foreign_threads.insert_or_assign(id, object);
    }

    void driver_manager::impl::end_thread(thread_record& record, const int32_t status)
    {
        using layout = kernel::ethread_layout;
        using process_layout = kernel::eprocess_layout;

        // What PspExitThread and KeTerminateThread do. The thread stays in the list of its process and in the table
        // of ids until its object is deleted.
        record.ended = true;
        record.condition = thread_condition{.state = kernel::thread_state_terminated};
        this->write_thread_condition(record.object, *record.condition, false);

        const auto flags = this->read<uint32_t>(record.object + layout::cross_thread_flags);
        this->write<uint32_t>(record.object + layout::cross_thread_flags, flags | layout::cross_flag_terminated);
        this->write<int32_t>(record.object + layout::exit_status, status);
        this->remove_entry(record.object + layout::kernel_thread_list_entry);

        // What the reaper does right after (PspReaper): the kernel stack is given back, the thread has none any more
        // and its process counts one stack less.
        this->write<uint64_t>(record.object + layout::initial_stack, 0);
        this->count_stack(record.process, -1);

        const auto active = this->read<uint32_t>(record.process + process_layout::active_threads);
        this->write<uint32_t>(record.process + process_layout::active_threads, active ? active - 1 : 0);

        if (status != kernel::status_thread_is_terminating)
        {
            this->write<int32_t>(record.process + process_layout::last_thread_exit_status, status);
        }
    }

    bool driver_manager::impl::refresh_threads()
    {
        const auto& threads = this->win_emu.process.threads;

        // One look at the threads tells whether any came, ended or went, and whether any does something else now.
        constexpr uint64_t prime = 0x100000001B3ULL;

        uint64_t state = threads.size();
        uint64_t conditions = 0;

        for (const auto& entry : threads)
        {
            const auto& thread = entry.second;
            const auto condition = this->condition_of(thread);

            state = (state * prime) ^ ((uint64_t{thread.id} << 1) | (thread.is_terminated() ? 1U : 0U));
            conditions = (conditions * prime) ^ thread.current_processor;

            conditions = (conditions * prime)
                ^ ((uint64_t{thread.id} << 32) | (uint64_t{condition.state} << 24)
                   | (uint64_t{condition.wait_reason} << 16)
                   | (uint64_t{static_cast<uint8_t>(condition.wait_mode)} << 8) | (condition.alertable ? 1U : 0U));
        }

        const auto changed = this->thread_state != state;
        const auto conditions_changed = changed || this->thread_conditions != conditions;

        this->thread_conditions = conditions;

        if (!changed)
        {
            if (conditions_changed)
            {
                this->refresh_thread_states();
            }

            return false;
        }

        this->thread_state = state;

        std::set<uint32_t> present{};

        for (const auto& entry : threads)
        {
            const auto& thread = entry.second;
            present.insert(thread.id);
            this->thread_object(thread.id);

            auto& record = this->thread_records.at(thread.id);

            if (!record.ended && thread.is_terminated())
            {
                this->end_thread(record, static_cast<int32_t>(thread.exit_status.value_or(STATUS_SUCCESS)));
                this->release_kernel_stack(thread.id);
            }
        }

        // A thread the emulator has let go of is one whose object Windows deletes (PspThreadDelete): it leaves the
        // list of its process.
        for (auto record = this->thread_records.begin(); record != this->thread_records.end();)
        {
            if (present.contains(record->first))
            {
                ++record;
                continue;
            }

            if (!record->second.ended)
            {
                this->end_thread(record->second, kernel::status_success);
                this->release_kernel_stack(record->first);
            }

            this->remove_entry(record->second.object + kernel::ethread_layout::thread_list_entry);
            this->kernel_waits.erase(record->first);
            record = this->thread_records.erase(record);
        }

        this->refresh_thread_states();

        return true;
    }

    uint64_t driver_manager::impl::attached_process(const uint32_t thread_id)
    {
        return this->read<uint64_t>(this->thread_object(thread_id) + kernel::ethread_layout::apc_state_process);
    }

    void driver_manager::impl::update_module_list()
    {
        using layout = kernel::kldr_layout;

        const auto list = this->exports_by_name.find("PsLoadedModuleList");

        if (list == this->exports_by_name.end())
        {
            return;
        }

        const auto head = list->second;

        if (!this->read<uint64_t>(head))
        {
            this->initialize_list(head);
        }

        this->map_listed_modules();

        struct listed_module
        {
            std::u16string path{};
            uint64_t base{};
            uint64_t size{};
            uint64_t entry_point{};
            uint64_t driver_object{};
            bool mapped{};
        };

        // The same modules, at the same addresses, as the program is shown (SystemModuleInformation).
        std::vector<listed_module> modules{};

        for (const auto& module : system_population::listed_kernel_modules(
                 this->win_emu.shows_populated_system(), this->win_emu.drivers.kernel_image_identity()
             ))
        {
            // A module of the list that was loaded for real is there as the driver it is.
            if (std::ranges::any_of(this->drivers, [&](const driver_record& driver) {
                    return system_population::is_same_module_file(module.path, driver.name);
                }))
            {
                continue;
            }

            modules.push_back({
                .path = u8_to_u16(module.path),
                .base = module.base,
                .size = module.size,
                .mapped = std::ranges::any_of(this->system_modules, [&](const auto& entry) {
                    return entry.second->image_base == module.base;
                }),
            });
        }

        for (const auto& driver : this->drivers)
        {
            modules.push_back({
                .path = driver.image_path,
                .base = driver.module->image_base,
                .size = driver.module->size_of_image,
                .entry_point = driver.module->entry_point,
                .driver_object = driver.driver_object,
                .mapped = true,
            });
        }

        // What is gone leaves the list, and what is new is added at its end, as modules are when they load.
        for (auto entry = this->module_entries.begin(); entry != this->module_entries.end();)
        {
            if (std::ranges::any_of(modules, [&](const listed_module& module) { return module.base == entry->first; }))
            {
                ++entry;
                continue;
            }

            this->remove_entry(entry->second);
            this->free(entry->second);
            entry = this->module_entries.erase(entry);
        }

        for (const auto& module : modules)
        {
            if (this->module_entries.contains(module.base))
            {
                continue;
            }

            const auto entry = this->allocate(layout::size);
            this->write<uint64_t>(entry + layout::dll_base, module.base);
            this->write<uint32_t>(entry + layout::size_of_image, static_cast<uint32_t>(module.size));
            this->write_unicode_string(entry + layout::full_dll_name, module.path);
            this->write_unicode_string(entry + layout::base_dll_name, base_name(module.path));
            this->write<uint32_t>(entry + layout::flags, kldr_flags);
            this->write<uint16_t>(entry + layout::load_count, 1);

            auto entry_point = module.entry_point;

            if (module.mapped)
            {
                // The unwind data of an image that is there, the entry point its header names, and what the loader
                // copies from the header.
                const auto nt_headers = module.base + this->read<uint32_t>(module.base + 0x3C);
                this->write<uint32_t>(entry + layout::time_date_stamp, this->read<uint32_t>(nt_headers + 0x8));

                this->write<uint32_t>(
                    entry + layout::size_of_image_not_rounded, this->read<uint32_t>(nt_headers + 0x18 + 0x38)
                );

                this->write<uint32_t>(entry + layout::check_sum, this->read<uint32_t>(nt_headers + 0x18 + 0x40));

                const auto exception_directory = nt_headers + 0x18 + 112 + 3 * 8;

                if (const auto rva = this->read<uint32_t>(exception_directory))
                {
                    this->write<uint64_t>(entry + layout::exception_table, module.base + rva);

                    this->write<uint32_t>(
                        entry + layout::exception_table_size, this->read<uint32_t>(exception_directory + 4)
                    );
                }

                if (const auto rva = this->read<uint32_t>(nt_headers + 0x18 + 16); rva && !entry_point)
                {
                    entry_point = module.base + rva;
                }
            }

            this->write<uint64_t>(entry + layout::entry_point, entry_point ? entry_point : module.base + 0x1000);

            this->insert_tail(head, entry + layout::in_load_order_links);
            this->module_entries.emplace(module.base, entry);

            if (module.driver_object)
            {
                this->write<uint64_t>(module.driver_object + kernel::driver_object_layout::driver_section, entry);
            }
        }
    }
} // namespace sogen
