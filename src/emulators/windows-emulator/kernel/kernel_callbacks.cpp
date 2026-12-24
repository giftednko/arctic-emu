#include "../std_include.hpp"
#include "kernel_internal.hpp"

#include "../syscalls/syscall_utils.hpp"

// The callbacks with which drivers watch and filter what programs do: ObRegisterCallbacks for the handles to processes
// and threads, CmRegisterCallback for the registry. Security software lives on them - a driver takes the right to
// write a protected process's memory out of every handle that is opened to it, or refuses changes to its own keys.
//
// The system calls that open such a handle or touch the registry are intercepted before and after their handlers
// (before_syscall, after_syscall). The callbacks that come before the operation run on the calling thread, in the
// kernel, and the system call is made again when they are done; what they decided is kept until then. The callbacks
// that come after it run before the call returns to the program.
namespace sogen
{
    namespace
    {
        using impl = driver_manager::impl;

        constexpr kernel::ntstatus status_access_denied = static_cast<kernel::ntstatus>(0xC0000022);
        constexpr kernel::ntstatus status_callback_bypass = static_cast<kernel::ntstatus>(0xC0000503);
        constexpr kernel::ntstatus status_altitude_collision = static_cast<kernel::ntstatus>(0xC01C0011);

        constexpr uint16_t force_integrity = 0x80;
        constexpr uint16_t registration_version = 0x100;
        constexpr uint32_t all_access = 0x1FFFFF;
        constexpr uint32_t operation_create = 1;
        constexpr uint32_t operation_duplicate = 2;
        constexpr uint32_t duplicate_same_access = 2;
        constexpr uint64_t current_process_handle = ~uint64_t{0};
        constexpr uint64_t current_thread_handle = ~uint64_t{1};

        // OB_PRE_OPERATION_INFORMATION, with the parameters it points to right behind it, and
        // OB_POST_OPERATION_INFORMATION with its parameters.
        constexpr uint64_t ob_object = 0x8;
        constexpr uint64_t ob_object_type = 0x10;
        constexpr uint64_t ob_call_context = 0x18;
        constexpr uint64_t ob_pre_parameters = 0x20;
        constexpr uint64_t ob_pre_block = 0x30;
        constexpr uint64_t ob_post_status = 0x20;
        constexpr uint64_t ob_post_parameters = 0x28;
        constexpr uint64_t ob_post_block = 0x30;

        // REG_NOTIFY_CLASS
        constexpr uint32_t reg_pre_delete_key = 0;
        constexpr uint32_t reg_pre_set_value_key = 1;
        constexpr uint32_t reg_pre_delete_value_key = 2;
        constexpr uint32_t reg_pre_query_value_key = 8;
        constexpr uint32_t reg_post_delete_key = 15;
        constexpr uint32_t reg_post_set_value_key = 16;
        constexpr uint32_t reg_post_delete_value_key = 17;
        constexpr uint32_t reg_post_query_value_key = 23;
        constexpr uint32_t reg_pre_create_key = 26;
        constexpr uint32_t reg_post_create_key = 27;
        constexpr uint32_t reg_pre_open_key = 28;
        constexpr uint32_t reg_post_open_key = 29;

        // A key object: what a registry callback is handed as the key. It begins as the kernel's key body does, with
        // its signature, and carries the key's name for CmCallbackGetKeyObjectID.
        constexpr uint32_t key_body_signature = 0x6B793032;
        constexpr uint64_t key_object_name = 0x30;
        constexpr uint64_t key_object_size = 0x40;

        std::u16string to_lower(std::u16string text)
        {
            std::ranges::transform(text, text.begin(), [](const char16_t ch) {
                return ch >= u'A' && ch <= u'Z' ? static_cast<char16_t>(ch + 32) : ch;
            });

            return text;
        }

        // The position of a callback among the others. Higher altitudes are called first.
        double altitude_value(const std::u16string& altitude)
        {
            const auto text = u16_to_u8(altitude);
            return std::strtod(text.c_str(), nullptr);
        }

        template <typename T>
        std::optional<T> read_user(const syscall_context& c, const uint64_t address)
        {
            T value{};

            if (!address || !c.emu.try_read_memory(address, &value, sizeof(value)))
            {
                return std::nullopt;
            }

            return value;
        }

        // A UNICODE_STRING of the program's.
        std::optional<std::u16string> read_user_string(const syscall_context& c, const uint64_t address)
        {
            const auto length = read_user<uint16_t>(c, address);
            const auto buffer = read_user<uint64_t>(c, address + 8);

            if (!length || !buffer)
            {
                return std::nullopt;
            }

            std::u16string text(*length / 2, u'\0');

            if (!text.empty() && !c.emu.try_read_memory(*buffer, text.data(), text.size() * 2))
            {
                return std::nullopt;
            }

            return text;
        }

        // The name of a key as the kernel has it: \REGISTRY\MACHINE\...
        std::u16string key_name(const registry_key& key)
        {
            auto name = (key.hive.get() / key.path.get()).u16string();
            std::ranges::replace(name, u'/', u'\\');

            while (name.size() > 1 && name.back() == u'\\')
            {
                name.pop_back();
            }

            for (const std::u16string_view root : {u"\\REGISTRY\\MACHINE", u"\\REGISTRY\\USER", u"\\REGISTRY"})
            {
                if (name.size() >= root.size()
                    && to_lower(name.substr(0, root.size())) == to_lower(std::u16string{root}))
                {
                    name.replace(0, root.size(), root);
                    break;
                }
            }

            return name;
        }
    }

    // A UNICODE_STRING and its text in one block of pool.
    uint64_t impl::allocate_string_block(const std::u16string_view text)
    {
        const auto bytes = static_cast<uint16_t>(text.size() * 2);
        const auto block = this->allocate(kernel::unicode_string_layout::size + bytes + 2);

        this->win_emu.memory.write_memory(block + kernel::unicode_string_layout::size, text.data(), bytes);

        this->write<uint16_t>(block + kernel::unicode_string_layout::length, bytes);
        this->write<uint16_t>(block + kernel::unicode_string_layout::maximum_length, static_cast<uint16_t>(bytes + 2));

        this->write<uint64_t>(
            block + kernel::unicode_string_layout::buffer, block + kernel::unicode_string_layout::size
        );

        return block;
    }

    uint64_t impl::key_object(const std::u16string& name)
    {
        auto& object = this->key_objects[to_lower(name)];

        if (!object)
        {
            const auto bytes = static_cast<uint16_t>(name.size() * 2);
            object = this->allocate_object(key_object_size + bytes + 2, u"Key");

            this->write<uint32_t>(object, key_body_signature);
            this->write<uint16_t>(object + key_object_name + kernel::unicode_string_layout::length, bytes);

            this->write<uint16_t>(
                object + key_object_name + kernel::unicode_string_layout::maximum_length,
                static_cast<uint16_t>(bytes + 2)
            );

            this->write<uint64_t>(
                object + key_object_name + kernel::unicode_string_layout::buffer, object + key_object_size
            );

            this->win_emu.memory.write_memory(object + key_object_size, name.data(), bytes);
            this->key_object_addresses.insert(object);
        }

        return object;
    }

    // --- registration -------------------------------------------------------------------------------------------

    int32_t impl::register_object_callbacks(const uint64_t registration, const uint64_t handle_address)
    {
        // OB_CALLBACK_REGISTRATION and the OB_OPERATION_REGISTRATIONs it points to.
        if (!registration || !handle_address || this->read<uint16_t>(registration) != registration_version)
        {
            return kernel::status_invalid_parameter;
        }

        const auto count = this->read<uint16_t>(registration + 2);
        const auto altitude = this->read_unicode_string(registration + 0x8);
        const auto context = this->read<uint64_t>(registration + 0x18);
        const auto operations = this->read<uint64_t>(registration + 0x20);
        const auto process_type = this->read<uint64_t>(this->exports_by_name.at("PsProcessType"));
        const auto thread_type = this->read<uint64_t>(this->exports_by_name.at("PsThreadType"));

        if (!count || !operations)
        {
            return kernel::status_invalid_parameter;
        }

        // The image a callback is in has to be signed to be checked on every load, as for the extended process
        // routine (MmVerifyCallbackFunctionCheckFlags).
        const auto integrity_checked = [&](const uint64_t routine) {
            const auto* driver = this->find_driver_of(routine);

            if (!driver)
            {
                return false;
            }

            const auto headers = driver->module->image_base + this->read<uint32_t>(driver->module->image_base + 0x3C);

            return (this->read<uint16_t>(headers + 0x18 + 70) & force_integrity) != 0;
        };

        std::vector<object_callback> added{};

        for (uint16_t i = 0; i < count; ++i)
        {
            const auto entry = operations + uint64_t{i} * 0x20;
            const auto type_address = this->read<uint64_t>(entry);

            object_callback callback{
                .altitude = altitude,
                .context = context,
                .object_type = type_address ? this->read<uint64_t>(type_address) : 0,
                .operations = this->read<uint32_t>(entry + 0x8),
                .pre = this->read<uint64_t>(entry + 0x10),
                .post = this->read<uint64_t>(entry + 0x18),
            };

            // Only processes and threads (and desktops, which there are none of here) can be watched.
            if ((callback.object_type != process_type && callback.object_type != thread_type) || !callback.operations
                || (!callback.pre && !callback.post))
            {
                return kernel::status_invalid_parameter;
            }

            if ((callback.pre && !integrity_checked(callback.pre))
                || (callback.post && !integrity_checked(callback.post)))
            {
                return status_access_denied;
            }

            added.push_back(std::move(callback));
        }

        if (std::ranges::any_of(this->object_callbacks, [&](const object_callback& other) {
                return other.altitude == altitude;
            }))
        {
            return status_altitude_collision;
        }

        const auto handle = this->allocate(0x20);

        for (auto& callback : added)
        {
            callback.registration = handle;
            this->object_callbacks.push_back(std::move(callback));
        }

        std::ranges::stable_sort(this->object_callbacks, [](const object_callback& a, const object_callback& b) {
            return altitude_value(a.altitude) > altitude_value(b.altitude);
        });

        this->write<uint64_t>(handle_address, handle);

        this->log().info(
            "Driver registered %u object callback(s) at altitude %s\n", count, u16_to_u8(altitude).c_str()
        );

        return kernel::status_success;
    }

    void impl::unregister_object_callbacks(const uint64_t handle)
    {
        if (std::erase_if(
                this->object_callbacks, [&](const object_callback& callback) { return callback.registration == handle; }
            )
            > 0)
        {
            this->free(handle);
        }
    }

    int32_t impl::register_registry_callback(
        const uint64_t routine,
        const std::optional<std::u16string>& altitude,
        const uint64_t context,
        const uint64_t cookie_address
    )
    {
        if (!routine || !cookie_address)
        {
            return kernel::status_invalid_parameter;
        }

        // CmRegisterCallback has no altitude: its callbacks come after the ones that have.
        if (altitude && std::ranges::any_of(this->registry_callbacks, [&](const registry_callback& other) {
                return other.altitude && *other.altitude == *altitude;
            }))
        {
            return status_altitude_collision;
        }

        const auto cookie = this->next_cookie++;

        this->registry_callbacks.push_back(
            registry_callback{.cookie = cookie, .altitude = altitude, .routine = routine, .context = context}
        );

        std::ranges::stable_sort(this->registry_callbacks, [](const registry_callback& a, const registry_callback& b) {
            return (a.altitude ? altitude_value(*a.altitude) : -1.0)
                > (b.altitude ? altitude_value(*b.altitude) : -1.0);
        });

        this->write<uint64_t>(cookie_address, cookie);

        // The context comes first to the callback, so a driver that registers a gadget of the kernel as its
        // routine - a jmp rcx, say - keeps its own routine in the context. Both belong in the line.
        this->log().info(
            "Driver registered a registry callback at 0x%" PRIx64 " (context 0x%" PRIx64 ")\n", routine, context
        );

        return kernel::status_success;
    }

    int32_t impl::unregister_registry_callback(const uint64_t cookie)
    {
        return std::erase_if(
                   this->registry_callbacks,
                   [&](const registry_callback& callback) { return callback.cookie == cookie; }
               ) > 0
            ? kernel::status_success
            : kernel::status_invalid_parameter;
    }

    // --- the access a driver took out of a handle ---------------------------------------------------------------

    // The handles a program has are one per object here, so the access that was left of the latest handle to an
    // object is the access of all of them. A system call that needs a right the driver took fails as on Windows.
    bool impl::denies_access(const syscall_context& c, const std::string_view name) const
    {
        struct rule
        {
            std::string_view name{};
            size_t argument{};
            uint32_t access{};

            // Whether the call needs all of the rights or any one of them.
            bool any_suffices{};
        };

        constexpr uint32_t process_query = 0x400 | 0x1000;
        constexpr uint32_t thread_query = 0x40 | 0x800;
        constexpr uint32_t thread_set = 0x20 | 0x400;

        static constexpr std::array rules{
            rule{.name = "NtReadVirtualMemory", .argument = 0, .access = 0x10},
            rule{.name = "NtWriteVirtualMemory", .argument = 0, .access = 0x20},
            rule{.name = "NtProtectVirtualMemory", .argument = 0, .access = 0x8},
            rule{.name = "NtAllocateVirtualMemory", .argument = 0, .access = 0x8},
            rule{.name = "NtAllocateVirtualMemoryEx", .argument = 0, .access = 0x8},
            rule{.name = "NtFreeVirtualMemory", .argument = 0, .access = 0x8},
            rule{.name = "NtQueryVirtualMemory", .argument = 0, .access = process_query, .any_suffices = true},
            rule{.name = "NtTerminateProcess", .argument = 0, .access = 0x1},
            rule{.name = "NtSuspendProcess", .argument = 0, .access = 0x800},
            rule{.name = "NtResumeProcess", .argument = 0, .access = 0x800},
            rule{.name = "NtQueryInformationProcess", .argument = 0, .access = process_query, .any_suffices = true},
            rule{.name = "NtSetInformationProcess", .argument = 0, .access = 0x200},
            rule{.name = "NtCreateThreadEx", .argument = 3, .access = 0x2},
            rule{.name = "NtDuplicateObject", .argument = 0, .access = 0x40},
            rule{.name = "NtDuplicateObject", .argument = 2, .access = 0x40},
            rule{.name = "NtTerminateThread", .argument = 0, .access = 0x1},
            rule{.name = "NtSuspendThread", .argument = 0, .access = 0x2},
            rule{.name = "NtResumeThread", .argument = 0, .access = 0x2},
            rule{.name = "NtGetContextThread", .argument = 0, .access = 0x8},
            rule{.name = "NtSetContextThread", .argument = 0, .access = 0x10},
            rule{.name = "NtQueueApcThread", .argument = 0, .access = 0x10},
            rule{.name = "NtQueueApcThreadEx", .argument = 0, .access = 0x10},
            rule{.name = "NtQueryInformationThread", .argument = 0, .access = thread_query, .any_suffices = true},
            rule{.name = "NtSetInformationThread", .argument = 0, .access = thread_set, .any_suffices = true},
        };

        for (const auto& entry : rules)
        {
            if (entry.name != name)
            {
                continue;
            }

            const auto denied = this->denied_access.find(get_syscall_argument(c, entry.argument));

            if (denied == this->denied_access.end())
            {
                continue;
            }

            const auto missing = denied->second & entry.access;

            if (entry.any_suffices ? missing == entry.access : missing != 0)
            {
                return true;
            }
        }

        return false;
    }

    // --- what a system call is to the callbacks -----------------------------------------------------------------

    std::optional<impl::intercepted_syscall> impl::describe_handle_call(
        const syscall_context& c,
        const std::string_view name
    )
    {
        const auto process_type = this->read<uint64_t>(this->exports_by_name.at("PsProcessType"));
        const auto thread_type = this->read<uint64_t>(this->exports_by_name.at("PsThreadType"));
        auto& process = this->win_emu.process;

        intercepted_syscall call{};
        call.call_context_offset = ob_call_context;

        const auto thread_object_of = [&](const uint64_t thread_id) -> uint64_t {
            const auto id = static_cast<uint32_t>(thread_id);

            return process.thread_handles_by_id.contains(id) && !this->kernel_threads.contains(id)
                ? this->thread_object(id)
                : 0;
        };

        if (name == "NtOpenProcess" || name == "NtOpenThread")
        {
            // (Handle, DesiredAccess, ObjectAttributes, ClientId)
            const auto process_id = read_user<uint64_t>(c, get_syscall_argument(c, 3));
            const auto thread_id = read_user<uint64_t>(c, get_syscall_argument(c, 3) + 8);

            if (!process_id || !thread_id || !get_syscall_argument(c, 0))
            {
                return std::nullopt;
            }

            if (name == "NtOpenThread")
            {
                call.object = thread_object_of(*thread_id);
                call.object_type = thread_type;
            }
            else if (const auto object = this->process_objects.find(*process_id); object != this->process_objects.end())
            {
                call.object = object->second;
                call.object_type = process_type;
            }

            call.operation = operation_create;
            call.original_access = static_cast<uint32_t>(get_syscall_argument(c, 1));
            call.handle_address = get_syscall_argument(c, 0);
        }
        else if (name == "NtDuplicateObject")
        {
            // (SourceProcess, SourceHandle, TargetProcess, TargetHandle, DesiredAccess, HandleAttributes, Options)
            const auto source = get_syscall_argument(c, 1);
            handle value{};

            value.bits = source;

            if (source == current_process_handle || value == GUEST_PROCESS_HANDLE)
            {
                call.object = this->current_process;
                call.object_type = process_type;
            }
            else if (source == current_thread_handle)
            {
                call.object = this->thread_object(c.vcpu.thread().id);
                call.object_type = thread_type;
            }
            else if (const auto* thread = process.threads.get(value))
            {
                call.object = thread_object_of(thread->id);
                call.object_type = thread_type;
            }

            // A copy with the same access has what the source handle has.
            const auto denied = this->denied_access.find(source);

            call.operation = operation_duplicate;

            call.original_access = (get_syscall_argument(c, 6) & duplicate_same_access) != 0
                ? all_access & ~(denied == this->denied_access.end() ? 0 : denied->second)
                : static_cast<uint32_t>(get_syscall_argument(c, 4));

            call.handle_address = get_syscall_argument(c, 3);
        }

        if (!call.object)
        {
            return std::nullopt;
        }

        for (const auto& callback : this->object_callbacks)
        {
            if (callback.object_type == call.object_type && (callback.operations & call.operation) != 0)
            {
                call.targets.push_back(
                    callback_target{.pre = callback.pre, .post = callback.post, .context = callback.context}
                );
            }
        }

        if (call.targets.empty())
        {
            return std::nullopt;
        }

        // OB_PRE_OPERATION_INFORMATION, and behind it the parameters: the access wanted, the access first wanted and,
        // for a copy, the processes the handle goes from and to.
        call.information = this->allocate(ob_pre_block + 0x20);
        call.allocations.push_back(call.information);

        this->write<uint32_t>(call.information, call.operation);
        this->write<uint64_t>(call.information + ob_object, call.object);
        this->write<uint64_t>(call.information + ob_object_type, call.object_type);
        this->write<uint64_t>(call.information + ob_pre_parameters, call.information + ob_pre_block);
        this->write<uint32_t>(call.information + ob_pre_block, call.original_access);
        this->write<uint32_t>(call.information + ob_pre_block + 4, call.original_access);

        if (call.operation == operation_duplicate)
        {
            this->write<uint64_t>(call.information + ob_pre_block + 0x8, this->current_process);
            this->write<uint64_t>(call.information + ob_pre_block + 0x10, this->current_process);
        }

        return call;
    }

    std::optional<impl::intercepted_syscall> impl::describe_registry_call(
        const syscall_context& c,
        const std::string_view name
    )
    {
        auto& process = this->win_emu.process;

        intercepted_syscall call{};
        call.registry = true;

        const auto key_of = [&](const uint64_t key_handle) -> std::optional<std::u16string> {
            handle value{};
            value.bits = key_handle;

            const auto* key = process.registry_keys.get(value);

            return key ? std::optional{key_name(*key)} : std::nullopt;
        };

        const auto string_block = [&](const std::u16string_view text) {
            const auto block = this->allocate_string_block(text);
            call.allocations.push_back(block);

            return block;
        };

        const auto information = [&](const size_t size, const uint64_t call_context_offset) {
            call.information = this->allocate(size);
            call.allocations.push_back(call.information);
            call.call_context_offset = call_context_offset;

            return call.information;
        };

        if (name == "NtCreateKey" || name == "NtOpenKey" || name == "NtOpenKeyEx")
        {
            // (KeyHandle, DesiredAccess, ObjectAttributes, ...): OBJECT_ATTRIBUTES has the root key and the name.
            const auto attributes = get_syscall_argument(c, 2);
            const auto root = read_user<uint64_t>(c, attributes + 0x8);
            const auto name_address = read_user<uint64_t>(c, attributes + 0x10);
            const auto flags = read_user<uint32_t>(c, attributes + 0x18);

            if (!root || !name_address || !flags || !get_syscall_argument(c, 0))
            {
                return std::nullopt;
            }

            auto complete = *name_address ? read_user_string(c, *name_address) : std::optional{std::u16string{}};

            if (!complete)
            {
                return std::nullopt;
            }

            if (*root)
            {
                const auto root_name = key_of(*root);

                if (!root_name)
                {
                    return std::nullopt;
                }

                complete = complete->empty() ? *root_name : *root_name + u"\\" + *complete;
            }

            // REG_CREATE_KEY_INFORMATION_V1, which is REG_OPEN_KEY_INFORMATION_V1 as well. The name is complete, so
            // there is no root object.
            const auto create = name == "NtCreateKey";

            // The options: NtCreateKey has them sixth, NtOpenKeyEx fourth, and NtOpenKey has none.
            uint64_t options = 0;

            if (create)
            {
                options = get_syscall_argument(c, 5);
            }
            else if (name == "NtOpenKeyEx")
            {
                options = get_syscall_argument(c, 3);
            }

            const auto complete_name = string_block(*complete);
            const auto info = information(0x90, 0x50);

            this->write<uint64_t>(info + 0x00, complete_name);
            this->write<uint64_t>(info + 0x10, this->read<uint64_t>(this->exports_by_name.at("CmKeyObjectType")));
            this->write<uint32_t>(info + 0x18, static_cast<uint32_t>(options));
            this->write<uint32_t>(info + 0x38, static_cast<uint32_t>(get_syscall_argument(c, 1)));
            this->write<uint64_t>(info + 0x40, create ? get_syscall_argument(c, 6) : 0);
            this->write<uint64_t>(info + 0x48, info + 0x88);
            this->write<uint64_t>(info + 0x68, 1);
            this->write<uint64_t>(info + 0x70, complete_name);
            this->write<uint32_t>(info + 0x7C, *flags);
            this->write<uint8_t>(info + 0x80, 1);

            call.pre_class = create ? reg_pre_create_key : reg_pre_open_key;
            call.post_class = create ? reg_post_create_key : reg_post_open_key;
            call.handle_address = get_syscall_argument(c, 0);
        }
        else if (
            name == "NtSetValueKey" || name == "NtDeleteValueKey" || name == "NtQueryValueKey" || name == "NtDeleteKey"
        )
        {
            const auto key = key_of(get_syscall_argument(c, 0));

            if (!key)
            {
                return std::nullopt;
            }

            call.key_object = this->key_object(*key);

            uint64_t value_name{};

            if (name != "NtDeleteKey")
            {
                const auto text = read_user_string(c, get_syscall_argument(c, 1));

                if (!text)
                {
                    return std::nullopt;
                }

                value_name = string_block(*text);
            }

            if (name == "NtSetValueKey")
            {
                // REG_SET_VALUE_KEY_INFORMATION: (KeyHandle, ValueName, TitleIndex, Type, Data, DataSize)
                const auto info = information(0x40, 0x28);
                this->write<uint64_t>(info + 0x08, value_name);
                this->write<uint32_t>(info + 0x10, static_cast<uint32_t>(get_syscall_argument(c, 2)));
                this->write<uint32_t>(info + 0x14, static_cast<uint32_t>(get_syscall_argument(c, 3)));
                this->write<uint64_t>(info + 0x18, get_syscall_argument(c, 4));
                this->write<uint32_t>(info + 0x20, static_cast<uint32_t>(get_syscall_argument(c, 5)));

                call.pre_class = reg_pre_set_value_key;
                call.post_class = reg_post_set_value_key;
            }
            else if (name == "NtDeleteValueKey")
            {
                // REG_DELETE_VALUE_KEY_INFORMATION
                const auto info = information(0x28, 0x10);
                this->write<uint64_t>(info + 0x08, value_name);
                call.pre_class = reg_pre_delete_value_key;
                call.post_class = reg_post_delete_value_key;
            }
            else if (name == "NtQueryValueKey")
            {
                // REG_QUERY_VALUE_KEY_INFORMATION: (KeyHandle, ValueName, Class, Information, Length, ResultLength)
                const auto info = information(0x48, 0x30);
                this->write<uint64_t>(info + 0x08, value_name);
                this->write<uint32_t>(info + 0x10, static_cast<uint32_t>(get_syscall_argument(c, 2)));
                this->write<uint64_t>(info + 0x18, get_syscall_argument(c, 3));
                this->write<uint32_t>(info + 0x20, static_cast<uint32_t>(get_syscall_argument(c, 4)));
                this->write<uint64_t>(info + 0x28, get_syscall_argument(c, 5));

                call.pre_class = reg_pre_query_value_key;
                call.post_class = reg_post_query_value_key;
            }
            else
            {
                // REG_DELETE_KEY_INFORMATION
                information(0x20, 0x08);
                call.pre_class = reg_pre_delete_key;
                call.post_class = reg_post_delete_key;
            }

            this->write<uint64_t>(call.information, call.key_object);
        }
        else
        {
            return std::nullopt;
        }

        for (const auto& callback : this->registry_callbacks)
        {
            call.targets.push_back(
                callback_target{.pre = callback.routine, .post = callback.routine, .context = callback.context}
            );
        }

        return call;
    }

    void impl::release_intercepted(intercepted_syscall& call)
    {
        for (const auto allocation : call.allocations)
        {
            this->free(allocation);
        }

        call.allocations.clear();
    }

    // Queues the next callback that comes before the operation, from the given one on. A callback leaves a context
    // for its own callback after the operation; a registry callback that answers anything but success ends the
    // operation with its answer, and the ones after it are not asked.
    bool impl::queue_pre_callback(const uint32_t thread_id, size_t index)
    {
        const auto entry = this->intercepted.find(thread_id);

        if (entry == this->intercepted.end())
        {
            return false;
        }

        auto& call = entry->second;

        while (index < call.targets.size() && !call.targets[index].pre)
        {
            ++index;
        }

        if (index >= call.targets.size())
        {
            return false;
        }

        const auto& target = call.targets[index];
        notification pending{};

        pending.routine = target.pre;

        pending.arguments = call.registry ? std::vector<uint64_t>{target.context, call.pre_class, call.information}
                                          : std::vector<uint64_t>{target.context, call.information};

        pending.on_return = [this, thread_id, index](const uint64_t result) {
            const auto found = this->intercepted.find(thread_id);

            if (found == this->intercepted.end() || index >= found->second.targets.size())
            {
                return;
            }

            auto& current = found->second;
            const auto slot = current.information + current.call_context_offset;

            current.targets[index].call_context = this->read<uint64_t>(slot);
            this->write<uint64_t>(slot, 0);

            if (current.registry && static_cast<int32_t>(result) != kernel::status_success)
            {
                current.status = static_cast<int32_t>(result);
                return;
            }

            this->queue_pre_callback(thread_id, index + 1);
        };

        // It runs next, before whatever else is due.
        this->pending_notifications.push_front(std::move(pending));

        return true;
    }

    // --- the system call dispatcher's side ----------------------------------------------------------------------

    bool driver_manager::in_kernel(const uint32_t thread_id) const
    {
        return this->impl_->in_kernel(thread_id);
    }

    bool driver_manager::intercepts_syscalls() const
    {
        const auto& k = *this->impl_;

        return !k.object_callbacks.empty() || !k.registry_callbacks.empty() || !k.denied_access.empty()
            || !k.intercepted.empty();
    }

    driver_manager::syscall_verdict driver_manager::before_syscall(
        const syscall_context& c,
        const std::string_view name,
        const uint64_t address
    )
    {
        auto& k = *this->impl_;
        const auto thread_id = c.vcpu.thread().id;

        // What drivers do themselves, and what the kernel's own threads do, is not filtered.
        if (k.in_kernel(thread_id) || k.kernel_threads.contains(thread_id))
        {
            return {};
        }

        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        if (const auto entry = k.intercepted.find(thread_id); entry != k.intercepted.end())
        {
            auto& call = entry->second;

            if (call.address == address)
            {
                if (!std::exchange(call.pre_running, false))
                {
                    // The call is made again for a reason of its own. Its callbacks have run.
                    return {};
                }

                if (call.registry && call.status != kernel::status_success)
                {
                    // A callback ended the operation: with its status, or as done when it said to bypass it.
                    const auto status = call.status == status_callback_bypass ? kernel::status_success : call.status;

                    k.release_intercepted(call);
                    k.intercepted.erase(entry);

                    return {.status = status};
                }

                return {};
            }

            // The thread left the call that was noted for it.
            k.release_intercepted(call);
            k.intercepted.erase(entry);
        }

        if (k.denies_access(c, name))
        {
            return {.status = status_access_denied};
        }

        auto call = !k.object_callbacks.empty() ? k.describe_handle_call(c, name) : std::nullopt;

        if (!call && !k.registry_callbacks.empty())
        {
            call = k.describe_registry_call(c, name);
        }

        if (!call)
        {
            return {};
        }

        call->address = address;

        auto& stored = k.intercepted[thread_id];
        stored = std::move(*call);

        if (!k.queue_pre_callback(thread_id, 0))
        {
            return {};
        }

        // The callbacks run now, and the thread makes the system call again once they are done.
        stored.pre_running = true;
        c.vcpu.thread().retriggered_syscall_ip = address;
        k.run_notifications(c.vcpu, address, true);

        return {.deferred = true};
    }

    void driver_manager::after_syscall(const syscall_context& c, const std::string_view name, const uint64_t address)
    {
        auto& k = *this->impl_;
        const auto thread_id = c.vcpu.thread().id;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};
        const auto status = static_cast<int32_t>(c.vcpu.x64_cpu().reg(x86_register::rax));

        const auto entry = k.intercepted.find(thread_id);

        // A handle that is made when no callback has a say - a new thread's, or one that is opened while no driver
        // watches - has the access that was asked for.
        if (!k.denied_access.empty() && kernel::nt_success(status) && entry == k.intercepted.end()
            && (name == "NtCreateThreadEx" || name == "NtOpenProcess" || name == "NtOpenThread"))
        {
            if (const auto made = read_user<uint64_t>(c, get_syscall_argument(c, 0)))
            {
                k.denied_access.erase(*made);
            }
        }

        if (entry == k.intercepted.end() || entry->second.address != address || entry->second.pre_running)
        {
            return;
        }

        auto call = std::move(entry->second);

        k.intercepted.erase(entry);

        const auto succeeded = kernel::nt_success(status);

        const auto new_handle = succeeded && call.handle_address
            ? read_user<uint64_t>(c, call.handle_address).value_or(0)
            : 0;

        size_t queued = 0;

        if (!call.registry)
        {
            // The callbacks can take rights away and cannot add any.
            const auto allowed = k.read<uint32_t>(call.information + ob_pre_block) & call.original_access;
            const auto denied = call.original_access & ~allowed;

            if (new_handle && new_handle != current_process_handle && new_handle != current_thread_handle)
            {
                if (denied)
                {
                    k.denied_access[new_handle] = denied;
                }
                else
                {
                    k.denied_access.erase(new_handle);
                }
            }

            // The callbacks after the operation, in the opposite order.
            for (const auto& target : call.targets | std::views::reverse)
            {
                if (!target.post)
                {
                    continue;
                }

                const auto info = k.allocate(ob_post_block + 0x8);
                k.write<uint32_t>(info, call.operation);
                k.write<uint64_t>(info + ob_object, call.object);
                k.write<uint64_t>(info + ob_object_type, call.object_type);
                k.write<uint64_t>(info + ob_call_context, target.call_context);
                k.write<int32_t>(info + ob_post_status, status);
                k.write<uint64_t>(info + ob_post_parameters, info + ob_post_block);
                k.write<uint32_t>(info + ob_post_block, succeeded ? allowed : 0);

                k.pending_notifications.push_back(
                    impl::notification{
                        .routine = target.post,
                        .arguments = {target.context, info},
                        .allocations = {info},
                    }
                );

                ++queued;
            }
        }
        else
        {
            // A key that was opened or created is known from here on.
            auto object = call.key_object;

            if (new_handle)
            {
                handle value{};
                value.bits = new_handle;

                if (const auto* key = k.win_emu.process.registry_keys.get(value))
                {
                    object = k.key_object(key_name(*key));
                }
            }

            for (const auto& target : call.targets | std::views::reverse)
            {
                // REG_POST_OPERATION_INFORMATION
                const auto info = k.allocate(0x38);
                k.write<uint64_t>(info + 0x00, object);
                k.write<int32_t>(info + 0x08, status);
                k.write<uint64_t>(info + 0x10, call.information);
                k.write<int32_t>(info + 0x18, status);
                k.write<uint64_t>(info + 0x20, target.call_context);

                k.pending_notifications.push_back(
                    impl::notification{
                        .routine = target.post,
                        .arguments = {target.context, call.post_class, info},
                        .allocations = {info},
                    }
                );

                ++queued;
            }
        }

        // What the callbacks before the operation were handed stays until the last one after it has returned.
        if (queued == 0)
        {
            k.release_intercepted(call);
            return;
        }

        auto& last = k.pending_notifications.back().allocations;
        last.insert(last.end(), call.allocations.begin(), call.allocations.end());
    }
} // namespace sogen
