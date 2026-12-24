#include "kernel_internal.hpp"

#include "kernel_object_types.hpp"

// The object manager as drivers read it: the object types, the header before every object, which names its type, and
// the handle table of a process (Windows 11 24H2). The handle table is made from the handles the program has whenever
// a driver asks for it.
namespace sogen
{
    namespace
    {
        using header = kernel::object_header_layout;
        using type_layout = kernel::object_type_layout;
        using table_layout = kernel::handle_table_layout;

        // The variables of the kernel that name a type, and the type each names.
        constexpr std::array<std::pair<std::string_view, std::u16string_view>, 29> type_variables{
            {
                {"PsProcessType", u"Process"},
                {"PsThreadType", u"Thread"},
                {"PsJobType", u"Job"},
                {"PsPartitionType", u"Partition"},
                {"PsSiloContextPagedType", u"PsSiloContextPaged"},
                {"PsSiloContextNonPagedType", u"PsSiloContextNonPaged"},
                {"IoFileObjectType", u"File"},
                {"IoDeviceObjectType", u"Device"},
                {"IoDriverObjectType", u"Driver"},
                {"IoAdapterObjectType", u"Adapter"},
                {"IoCompletionObjectType", u"IoCompletion"},
                {"ExEventObjectType", u"Event"},
                {"ExSemaphoreObjectType", u"Semaphore"},
                {"ExTimerObjectType", u"Timer"},
                {"ExDesktopObjectType", u"Desktop"},
                {"ExWindowStationObjectType", u"WindowStation"},
                {"ExActivationObjectType", u"ActivationObject"},
                {"ExCompositionObjectType", u"Composition"},
                {"ExCoreMessagingObjectType", u"CoreMessaging"},
                {"ExRawInputManagerObjectType", u"RawInputManager"},
                {"SeTokenObjectType", u"Token"},
                {"CmKeyObjectType", u"Key"},
                {"MmSectionObjectType", u"Section"},
                {"LpcPortObjectType", u"ALPC Port"},
                {"AlpcPortObjectType", u"ALPC Port"},
                {"TmTransactionObjectType", u"TmTx"},
                {"TmResourceManagerObjectType", u"TmRm"},
                {"TmEnlistmentObjectType", u"TmEn"},
                {"TmTransactionManagerObjectType", u"TmTm"},
            },
        };

        // The type of the object a handle of the emulator stands for; none for what the window manager keeps.
        std::u16string_view type_of_handle(const handle value)
        {
            switch (value.value.type)
            {
            case handle_types::file:
            case handle_types::device:
                return u"File";

            case handle_types::event:
                return u"Event";

            case handle_types::section:
                return u"Section";

            case handle_types::symlink:
                return u"SymbolicLink";

            case handle_types::directory:
            case handle_types::private_namespace:
                return u"Directory";

            case handle_types::semaphore:
                return u"Semaphore";

            case handle_types::port:
                return u"ALPC Port";

            case handle_types::thread:
            case handle_types::managed_thread:
                return u"Thread";

            case handle_types::registry:
                return u"Key";

            case handle_types::mutant:
                return u"Mutant";

            case handle_types::token:
                return u"Token";

            case handle_types::timer:
                return u"Timer";

            case handle_types::desktop:
                return u"Desktop";

            case handle_types::io_completion:
                return u"IoCompletion";

            case handle_types::wait_completion_packet:
                return u"WaitCompletionPacket";

            case handle_types::worker_factory:
                return u"TpWorkerFactory";

            case handle_types::process:
                return u"Process";

            case handle_types::job:
                return u"Job";

            case handle_types::thread_state_change:
                return u"ThreadStateChange";

            case handle_types::window_station:
                return u"WindowStation";

            case handle_types::pcw_registration:
                return u"PcwObject";

            case handle_types::debug_object:
                return u"DebugObject";

            default:
                return {};
            }
        }

        const kernel::object_type_description* describe_type(const std::u16string_view name)
        {
            const auto entry = std::ranges::find(
                kernel::object_type_descriptions, name, &kernel::object_type_description::name
            );

            return entry == kernel::object_type_descriptions.end() ? nullptr : &*entry;
        }
    }

    // The types Windows has, each an object of the type Type, in the order of their indices. The kernel's variables
    // for them are set later, with its other exports (set_type_variables).
    void driver_manager::impl::create_object_types()
    {
        uint64_t state = this->win_emu.machine_seed() ^ 0x4F62436F6F6B6965ULL;
        state = (state ^ (state >> 30)) * 0xBF58476D1CE4E5B9ULL;
        this->header_cookie = static_cast<uint8_t>(state >> 32);

        const auto index_table = this->kernel_symbol("ObTypeIndexTable");

        if (const auto cookie = this->kernel_symbol("ObHeaderCookie"))
        {
            this->write<uint8_t>(*cookie, this->header_cookie);
        }

        if (index_table)
        {
            // The entry before the first type.
            this->write<uint64_t>(*index_table + 8, 0xBAD0B0B0);
        }

        for (const auto& type : kernel::object_type_descriptions)
        {
            this->type_indices.emplace(std::u16string(type.name), type.index);

            const auto object = this->allocate_object(type_layout::size, u"Type");
            this->object_types.emplace(type.index, object);

            this->initialize_list(object + type_layout::type_list);
            this->initialize_list(object + type_layout::callback_list);
            this->write_unicode_string(object + type_layout::name, type.name);
            this->write<uint8_t>(object + type_layout::index, type.index);

            const auto callbacks = type.name == u"Process" || type.name == u"Thread" || type.name == u"Desktop";

            const auto flags = (type.security_required ? type_layout::flag_security_required : 0)
                | (type.maintain_handle_count ? type_layout::flag_maintain_handle_count : 0)
                | (callbacks ? type_layout::flag_supports_callbacks : 0);

            const auto info = object + type_layout::type_info;
            this->write<uint16_t>(info + type_layout::info_length, static_cast<uint16_t>(type_layout::info_size));
            this->write<uint16_t>(info + type_layout::info_flags, static_cast<uint16_t>(flags));
            this->write<uint32_t>(info + type_layout::info_invalid_attributes, type.invalid_attributes);

            for (size_t i = 0; i < type.generic_mapping.size(); ++i)
            {
                this->write<uint32_t>(
                    info + type_layout::info_generic_mapping + i * sizeof(uint32_t), type.generic_mapping.at(i)
                );
            }

            this->write<uint32_t>(info + type_layout::info_valid_access, type.valid_access);
            this->write<uint32_t>(info + type_layout::info_pool_type, type.pool_type);
            this->write<uint32_t>(info + type_layout::info_paged_charge, type.paged_charge);
            this->write<uint32_t>(info + type_layout::info_non_paged_charge, type.non_paged_charge);

            // The pool tag of the type's objects: the first four characters of its name.
            uint32_t key = 0x20202020;

            for (size_t i = 0; i < std::min<size_t>(type.name.size(), 4); ++i)
            {
                key = (key & ~(0xFFU << (i * 8))) | (static_cast<uint32_t>(type.name.at(i) & 0xFF) << (i * 8));
            }

            this->write<uint32_t>(object + type_layout::key, key);

            if (index_table)
            {
                this->write<uint64_t>(*index_table + uint64_t{type.index} * sizeof(uint64_t), object);
            }
        }
    }

    void driver_manager::impl::set_type_variables()
    {
        for (const auto& [variable, type] : type_variables)
        {
            if (const auto entry = this->exports_by_name.find(std::string(variable));
                entry != this->exports_by_name.end())
            {
                this->write<uint64_t>(entry->second, this->object_type(type));
            }
        }
    }

    uint64_t driver_manager::impl::object_type(const std::u16string_view name) const
    {
        const auto index = this->type_indices.find(name);
        return index == this->type_indices.end() ? 0 : this->object_types.at(index->second);
    }

    // An object behind its header: the header says how many pointers and handles the object has and, in a byte that is
    // mixed with a cookie and with the header's own address, of which type it is.
    uint64_t driver_manager::impl::allocate_object(const size_t size, const std::u16string_view type)
    {
        const auto block = this->allocate(header::size + size);
        const auto object = block + header::size;
        const auto index = this->type_indices.find(type);
        const auto type_index = index == this->type_indices.end() ? uint8_t{0} : index->second;

        this->write<uint64_t>(block + header::pointer_count, 1);

        this->write<uint8_t>(
            block + header::type_index, static_cast<uint8_t>(type_index ^ this->header_cookie ^ ((block >> 8) & 0xFF))
        );

        this->object_blocks.emplace(object, block);

        if (const auto type_object = this->object_types.find(type_index); type_object != this->object_types.end())
        {
            const auto count = type_object->second + type_layout::total_objects;
            this->write<uint32_t>(count, this->read<uint32_t>(count) + 1);
        }

        return object;
    }

    uint64_t driver_manager::impl::type_of_object(const uint64_t object)
    {
        if (!this->object_blocks.contains(object))
        {
            return 0;
        }

        const auto block = object - header::size;

        const auto index = static_cast<uint8_t>(
            this->read<uint8_t>(block + header::type_index) ^ this->header_cookie ^ ((block >> 8) & 0xFF)
        );

        const auto type = this->object_types.find(index);

        return type == this->object_types.end() ? 0 : type->second;
    }

    // The object of a handle that names no process or thread, the same each time it is asked for. A file's or a
    // device's is its FILE_OBJECT (kernel_file_objects.cpp), and there is none when the handle is not open; the
    // handles the emulator has for the console are the exception, and their objects are FILE_OBJECTs by their first
    // fields alone.
    uint64_t driver_manager::impl::handle_object(const uint64_t handle_value)
    {
        handle value{};
        value.bits = handle_value;

        if (value.value.type == handle_types::file || value.value.type == handle_types::device)
        {
            if (const auto file = this->file_object(value))
            {
                return file;
            }

            if (!value.value.is_pseudo)
            {
                return 0;
            }
        }

        auto& object = this->objects_by_handle[handle_value];

        if (!object)
        {
            const auto type = type_of_handle(value);
            object = this->allocate_object(0x100, type);

            if (type == u"File")
            {
                this->write<uint16_t>(object + kernel::file_object_layout::type, kernel::io_type_file);

                this->write<uint16_t>(
                    object + kernel::file_object_layout::size_field,
                    static_cast<uint16_t>(kernel::file_object_layout::size)
                );
            }
        }

        return object;
    }

    // The object a handle of the program stands for, and the access it has to it: all the type allows but what a
    // driver took from the handle.
    std::optional<std::pair<uint64_t, uint32_t>> driver_manager::impl::describe_handle(const handle value)
    {
        const auto* type = describe_type(type_of_handle(value));

        if (!type)
        {
            return std::nullopt;
        }

        uint64_t object{};

        if (value.value.type == handle_types::thread)
        {
            const auto* thread = this->win_emu.process.threads.get(value);
            object = thread ? this->thread_object(thread->id) : 0;
        }
        else if (value.value.type == handle_types::process)
        {
            object = this->current_process;
        }
        else
        {
            object = this->handle_object(value.bits);
        }

        if (!object)
        {
            return std::nullopt;
        }

        const auto denied = this->denied_access.find(value.bits);
        const auto access = type->valid_access & ~(denied == this->denied_access.end() ? 0 : denied->second);

        return std::pair{object, access & table_layout::granted_access_mask};
    }

    // The table of a process, with an entry for each handle where the kernel looks it up: under a directory of
    // directories of pages, of 256 entries each, since the emulator's handles have the kind of their object in their
    // high bits. Only the program has handles.
    uint64_t driver_manager::impl::refresh_handle_table(const uint64_t process)
    {
        constexpr uint64_t page_bytes = table_layout::entries_per_page * table_layout::entry_size;
        constexpr uint64_t top_entries = 0x400;

        const auto table = process ? this->read<uint64_t>(process + kernel::eprocess_layout::object_table) : 0;

        if (!table)
        {
            return 0;
        }

        auto& pages = this->handle_tables[table];
        pages.entries.clear();

        if (!pages.top)
        {
            pages.top = this->allocate(top_entries * sizeof(uint64_t));
            this->initialize_list(table + table_layout::handle_table_list);

            this->write<uint64_t>(table + table_layout::quota_process, process);

            this->write<uint32_t>(
                table + table_layout::unique_process_id,
                static_cast<uint32_t>(this->read<uint64_t>(process + kernel::eprocess_layout::unique_process_id))
            );

            this->write<uint64_t>(table + table_layout::table_code, pages.top | 2);
        }

        for (const auto& [index, page] : pages.low)
        {
            const std::vector<std::byte> zeros(static_cast<size_t>(page_bytes));
            this->win_emu.memory.write_memory(page, zeros.data(), zeros.size());
        }

        uint64_t end = 0;

        if (process == this->current_process)
        {
            for (uint32_t type = 1; type < 0x80; ++type)
            {
                handle first{};
                first.value.type = type;
                first.value.id = 1;

                if (type_of_handle(first).empty())
                {
                    continue;
                }

                auto* store = this->win_emu.process.get_handle_store(first);

                for (const auto value : store ? store->handles() : std::vector<handle>{})
                {
                    const auto described = this->describe_handle(value);
                    const auto top_index = value.bits >> 19;

                    if (!described || top_index >= top_entries)
                    {
                        continue;
                    }

                    auto& middle = pages.middle[top_index];

                    if (!middle)
                    {
                        middle = this->allocate(0x200 * sizeof(uint64_t));
                        this->write<uint64_t>(pages.top + top_index * sizeof(uint64_t), middle);
                    }

                    auto& low = pages.low[value.bits >> 10];

                    if (!low)
                    {
                        low = this->allocate(static_cast<size_t>(page_bytes));
                        this->write<uint64_t>(middle + ((value.bits >> 10) & 0x1FF) * sizeof(uint64_t), low);
                    }

                    // HANDLE_TABLE_ENTRY: unlocked, with references to spare, the object's header, and the access.
                    const auto entry = low + ((value.bits >> 2) & 0xFF) * table_layout::entry_size;
                    const auto object_header = described->first - header::size;

                    this->write<uint64_t>(
                        entry,
                        ((object_header >> 4) << table_layout::object_pointer_shift) | table_layout::entry_references
                            | table_layout::entry_unlocked
                    );

                    this->write<uint64_t>(entry + 8, described->second);
                    this->write<uint64_t>(object_header + header::handle_count, 1);

                    pages.entries.emplace(value.bits, entry);
                    end = std::max(end, ((value.bits >> 10) + 1) << 10);
                }
            }
        }

        this->write<uint32_t>(table + table_layout::next_handle_needing_pool, static_cast<uint32_t>(end));

        return table;
    }

    // What a driver changed in an entry: access it took from the handle stays taken.
    void driver_manager::impl::apply_handle_entry(const uint64_t handle_value, const uint64_t entry)
    {
        handle value{};
        value.bits = handle_value;

        const auto described = this->describe_handle(value);

        if (!described)
        {
            return;
        }

        const auto granted = static_cast<uint32_t>(this->read<uint64_t>(entry + 8)) & table_layout::granted_access_mask;

        if (const auto taken = described->second & ~granted)
        {
            this->denied_access[handle_value] |= taken;
        }
    }

    // ExEnumHandleTable: the routine is called for one entry after another, each locked for it, which the routine
    // undoes itself as on Windows, until it answers TRUE or the entries end.
    void driver_manager::impl::enumerate_handles(
        vcpu_context& vcpu,
        const std::shared_ptr<handle_enumeration>& enumeration,
        const uint64_t resume_address
    )
    {
        const auto [handle_value, entry] = enumeration->entries.at(enumeration->next);
        this->write<uint64_t>(entry, this->read<uint64_t>(entry) & ~table_layout::entry_unlocked);

        const std::array<uint64_t, 4> arguments{enumeration->table, entry, handle_value, enumeration->parameter};

        this->call(
            vcpu,
            enumeration->routine,
            arguments,
            resume_address,
            [this, enumeration, resume_address, handle_value = handle_value, entry = entry](
                vcpu_context& current, const uint64_t result
            ) {
                this->apply_handle_entry(handle_value, entry);

                const auto found = (result & 0xFF) != 0;

                if (found && enumeration->handle_out)
                {
                    this->write<uint64_t>(enumeration->handle_out, handle_value);
                }

                if (found || ++enumeration->next >= enumeration->entries.size())
                {
                    current.x64_cpu().reg(x86_register::rax, uint64_t{found ? 1U : 0U});
                    return;
                }

                this->enumerate_handles(current, enumeration, resume_address);
            },
            true
        );
    }

    namespace kernel
    {
        namespace
        {
            constexpr uint64_t rundown_reference = 2;

            uint64_t status(const ntstatus value)
            {
                return static_cast<uint32_t>(value);
            }

            // (Process): the process's handle table, held against the process's exit (EPROCESS.RundownProtect).
            uint64_t ob_reference_process_handle_table(api_call& c)
            {
                auto& k = c.kernel;
                const auto table = k.refresh_handle_table(c.arg(0));

                if (table)
                {
                    const auto rundown = c.arg(0) + eprocess_layout::rundown_protect;
                    k.write<uint64_t>(rundown, k.read<uint64_t>(rundown) + rundown_reference);
                }

                return table;
            }

            uint64_t release_process_rundown(api_call& c)
            {
                const auto rundown = c.arg(0) + eprocess_layout::rundown_protect;
                const auto count = c.kernel.read<uint64_t>(rundown);

                c.kernel.write<uint64_t>(rundown, count - std::min(count, rundown_reference));

                return 0;
            }

            // PsAcquireProcessExitSynchronization(Process)
            uint64_t ps_acquire_process_exit_synchronization(api_call& c)
            {
                const auto rundown = c.arg(0) + eprocess_layout::rundown_protect;
                c.kernel.write<uint64_t>(rundown, c.kernel.read<uint64_t>(rundown) + rundown_reference);

                return status(status_success);
            }

            // (HandleTable, EnumHandleProcedure, EnumParameter, Handle)
            uint64_t ex_enum_handle_table(api_call& c)
            {
                auto& k = c.kernel;

                // The table is the one a process object names (EPROCESS.ObjectTable), and it is made now.
                const auto owner = std::ranges::find_if(k.process_objects, [&](const auto& process) {
                    return k.read<uint64_t>(process.second + eprocess_layout::object_table) == c.arg(0);
                });

                if (owner == k.process_objects.end() || !k.refresh_handle_table(owner->second))
                {
                    return 0;
                }

                const auto& entries = k.handle_tables.at(c.arg(0)).entries;

                if (entries.empty())
                {
                    return 0;
                }

                auto enumeration = std::make_shared<driver_manager::impl::handle_enumeration>();
                enumeration->table = c.arg(0);
                enumeration->routine = c.arg(1);
                enumeration->parameter = c.arg(2);
                enumeration->handle_out = c.arg(3);
                enumeration->entries.assign(entries.begin(), entries.end());

                k.enumerate_handles(c.vcpu, enumeration, c.return_address());
                c.deferred = true;

                return 0;
            }

            uint64_t ob_get_object_type(api_call& c)
            {
                return c.kernel.type_of_object(c.arg(0));
            }
        }

        std::vector<api_definition> handle_api_definitions()
        {
            const auto nt = [](const std::string_view name, const api_function function) {
                return api_definition{.module = "ntoskrnl.exe", .name = name, .function = function};
            };

            // The kernel has these two and does not export them.
            const auto nt_internal = [](const std::string_view name, const api_function function) {
                return api_definition{.module = "ntoskrnl.exe", .name = name, .function = function, .internal = true};
            };

            return {
                nt_internal("ObReferenceProcessHandleTable", ob_reference_process_handle_table),
                nt_internal("ObDereferenceProcessHandleTable", release_process_rundown),
                nt("PsAcquireProcessExitSynchronization", ps_acquire_process_exit_synchronization),
                nt("PsReleaseProcessExitSynchronization", release_process_rundown),
                nt("ExEnumHandleTable", ex_enum_handle_table),
                nt("ObGetObjectType", ob_get_object_type),
            };
        }
    }
}
