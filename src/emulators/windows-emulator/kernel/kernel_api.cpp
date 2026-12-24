// Emulated ntoskrnl.exe and hal.dll exports. The API coverage and the behaviour of the stubs follow Mandiant
// Speakeasy's kernel-mode API handlers (speakeasy/winenv/api/kernelmode, MIT license, see SPEAKEASY_LICENSE.txt).
#include "kernel_internal.hpp"
#include "../threads/cpu_context.hpp"
#include "../hardware/cpu_profile.hpp"
#include "../threads/exception_dispatch.hpp"
#include "../memory/memory_utils.hpp"
#include "physical_memory.hpp"
#include "../process/platform_security.hpp"

namespace sogen::kernel
{
    namespace
    {
        using impl = driver_manager::impl;

        uint64_t status(const ntstatus value)
        {
            return static_cast<uint64_t>(static_cast<uint32_t>(value));
        }

        std::u16string to_lower(const std::u16string_view text)
        {
            std::u16string result(text);

            for (auto& character : result)
            {
                if (character >= u'A' && character <= u'Z')
                {
                    character = static_cast<char16_t>(character - u'A' + u'a');
                }
            }

            return result;
        }

        template <typename T>
        void write_out(api_call& c, const uint64_t address, const T value)
        {
            if (address)
            {
                c.kernel.write(address, value);
            }
        }

        uint64_t kuser_qword(api_call& c, const uint64_t offset)
        {
            return c.kernel.read<uint64_t>(kuser_shared_data + offset);
        }

        uint64_t export_address(api_call& c, const std::string& name)
        {
            const auto entry = c.kernel.exports_by_name.find(name);
            return entry == c.kernel.exports_by_name.end() ? 0 : entry->second;
        }

        // Calls a guest function on the current thread and returns its result to the stub's caller.
        uint64_t call_and_return(api_call& c, const uint64_t function, const std::vector<uint64_t>& arguments)
        {
            c.kernel.call(
                c.vcpu,
                function,
                arguments,
                c.return_address(),
                [](vcpu_context& vcpu, const uint64_t result) { vcpu.x64_cpu().reg(x86_register::rax, result); },
                true
            );

            c.deferred = true;

            return 0;
        }

        // Calls a routine of a driver at a level the kernel raises to for it, and comes back at the caller's level:
        // the kernel gives the level back, whatever the routine left.
        uint64_t call_at_level(
            api_call& c,
            const uint64_t function,
            const std::vector<uint64_t>& arguments,
            const uint64_t level
        )
        {
            const auto before = c.cpu.reg(x86_register::cr8);

            c.kernel.call(
                c.vcpu,
                function,
                arguments,
                c.return_address(),
                [before](vcpu_context& vcpu, const uint64_t result) {
                    auto& cpu = vcpu.x64_cpu();
                    cpu.reg(x86_register::cr8, before);
                    cpu.reg(x86_register::rax, result);
                },
                true
            );

            c.cpu.reg(x86_register::cr8, level);
            c.deferred = true;

            return 0;
        }

        // Runs a guest function later on a system thread, as a work item, DPC or timer would. A thread that was
        // created for the function begins there, and can be a thread of the program.
        handle queue_call(
            driver_manager::impl& k,
            const uint64_t function,
            std::vector<uint64_t> arguments,
            const bool own_thread = false,
            const bool of_program = false
        )
        {
            std::vector<impl::call_request> calls{};

            calls.push_back(
                impl::call_request{
                    .prepare = [function, arguments = std::move(arguments)] { return std::pair{function, arguments}; },
                }
            );

            return k.queue_system_job(std::move(calls), own_thread ? function : 0, of_program);
        }

        handle queue_call(
            api_call& c,
            const uint64_t function,
            std::vector<uint64_t> arguments,
            const bool own_thread = false,
            const bool of_program = false
        )
        {
            return queue_call(c.kernel, function, std::move(arguments), own_thread, of_program);
        }

        // POOL_TYPE: code can run from the non-paged types that are not NonPagedPoolNx or another Nx type.
        bool is_executable_pool_type(const uint64_t type)
        {
            constexpr uint64_t paged = 0x1;
            constexpr uint64_t no_execute = 0x200;

            return (type & (paged | no_execute)) == 0;
        }

        uint64_t ex_allocate_pool_with_tag(api_call& c)
        {
            return c.kernel.allocate(c.arg(1), true, is_executable_pool_type(c.arg(0)));
        }

        uint64_t ex_allocate_pool2(api_call& c)
        {
            constexpr uint64_t pool_flag_uninitialized = 0x2;
            constexpr uint64_t pool_flag_non_paged_execute = 0x80;

            return c.kernel.allocate(
                c.arg(1), (c.arg(0) & pool_flag_uninitialized) == 0, (c.arg(0) & pool_flag_non_paged_execute) != 0
            );
        }

        uint64_t ex_free_pool(api_call& c)
        {
            c.kernel.free(c.arg(0));
            return 0;
        }

        uint64_t create_device(
            api_call& c,
            const uint64_t driver_object,
            const uint64_t extension_size,
            const uint64_t name_string,
            const uint64_t device_type,
            const uint64_t characteristics,
            const uint64_t device_out
        )
        {
            auto& k = c.kernel;
            const auto name = k.read_unicode_string(name_string);
            const auto key = to_lower(name);

            if (!name.empty() && k.devices_by_name.contains(key))
            {
                return status(status_object_name_collision);
            }

            const auto device = k.create_device_object(
                driver_object,
                extension_size,
                name,
                static_cast<uint32_t>(device_type),
                static_cast<uint32_t>(characteristics)
            );

            write_out<uint64_t>(c, device_out, device);

            k.log().info(
                "Driver created device %s (DEVICE_OBJECT 0x%" PRIx64 ")\n",
                name.empty() ? "<unnamed>" : u16_to_u8(name).c_str(),
                device
            );

            return status(status_success);
        }

        uint64_t io_create_device(api_call& c)
        {
            return create_device(c, c.arg(0), c.arg(1), c.arg(2), c.arg(3), c.arg(4), c.arg(6));
        }

        uint64_t io_create_device_secure(api_call& c)
        {
            return create_device(c, c.arg(0), c.arg(1), c.arg(2), c.arg(3), c.arg(4), c.arg(8));
        }

        void unlink_from_driver_device_list(
            driver_manager::impl& k,
            const uint64_t driver_object,
            const uint64_t device
        )
        {
            auto link = driver_object + driver_object_layout::device_object;

            for (size_t i = 0; i < 1024; ++i)
            {
                const auto current = k.read<uint64_t>(link);

                if (!current)
                {
                    return;
                }

                if (current == device)
                {
                    k.write<uint64_t>(link, k.read<uint64_t>(device + device_object_layout::next_device));
                    return;
                }

                link = current + device_object_layout::next_device;
            }
        }

        uint64_t io_delete_device(api_call& c)
        {
            auto& k = c.kernel;
            const auto device = c.arg(0);
            const auto entry = k.devices.find(device);

            if (entry == k.devices.end())
            {
                return 0;
            }

            unlink_from_driver_device_list(k, entry->second.driver_object, device);

            if (!entry->second.name.empty())
            {
                k.devices_by_name.erase(to_lower(entry->second.name));
            }

            k.devices.erase(entry);

            return 0;
        }

        uint64_t io_create_symbolic_link(api_call& c)
        {
            auto& k = c.kernel;
            const auto link = impl::normalize_link(k.read_unicode_string(c.arg(0)));
            const auto target = k.read_unicode_string(c.arg(1));

            if (link.empty() || target.empty())
            {
                return status(status_object_name_invalid);
            }

            if (!k.symbolic_links.try_emplace(link, target).second)
            {
                return status(status_object_name_collision);
            }

            k.log().info("Driver created symbolic link %s -> %s\n", u16_to_u8(link).c_str(), u16_to_u8(target).c_str());

            return status(status_success);
        }

        uint64_t io_delete_symbolic_link(api_call& c)
        {
            auto& k = c.kernel;
            const auto link = impl::normalize_link(k.read_unicode_string(c.arg(0)));

            return k.symbolic_links.erase(link) ? status(status_success) : status(status_object_name_not_found);
        }

        uint64_t io_get_device_object_pointer(api_call& c)
        {
            auto& k = c.kernel;
            const auto path = k.read_unicode_string(c.arg(0));
            uint64_t file{};

            if (const auto resolved = k.resolve_device_path(path))
            {
                file = k.create_file_object(resolved->first, resolved->second);
                k.mark_handle_created(file);
            }
            else
            {
                file = k.open_system_device(path);
            }

            if (!file)
            {
                return status(status_object_name_not_found);
            }

            write_out<uint64_t>(c, c.arg(2), file);
            write_out<uint64_t>(c, c.arg(3), k.related_device(file, true));

            return status(status_success);
        }

        uint64_t attach_device(api_call& c, const uint64_t source, const uint64_t target)
        {
            auto& k = c.kernel;
            const auto top = k.attached_top(target);

            k.write<uint64_t>(top + device_object_layout::attached_device, source);

            k.write<int8_t>(
                source + device_object_layout::stack_size,
                static_cast<int8_t>(k.read<int8_t>(top + device_object_layout::stack_size) + 1)
            );

            return top;
        }

        uint64_t io_attach_device_to_device_stack(api_call& c)
        {
            return attach_device(c, c.arg(0), c.arg(1));
        }

        uint64_t io_attach_device_to_device_stack_safe(api_call& c)
        {
            write_out<uint64_t>(c, c.arg(2), attach_device(c, c.arg(0), c.arg(1)));
            return status(status_success);
        }

        uint64_t io_detach_device(api_call& c)
        {
            c.kernel.write<uint64_t>(c.arg(0) + device_object_layout::attached_device, 0);
            return 0;
        }

        uint64_t io_get_attached_device(api_call& c)
        {
            return c.kernel.attached_top(c.arg(0));
        }

        uint64_t iof_call_driver(api_call& c)
        {
            const auto device = c.arg(0);
            const auto irp = c.arg(1);
            const auto routine = c.kernel.enter_next_stack_location(device, irp);

            return call_and_return(c, routine, {device, irp});
        }

        // Completes the request and returns the result to the caller, after the completion routines if there are any.
        uint64_t complete_request(api_call& c, const uint64_t irp, const uint64_t result)
        {
            const auto finished = [result](vcpu_context& vcpu) {
                vcpu.x64_cpu().reg(x86_register::rax, result);
            };

            if (!c.kernel.complete_irp(c.vcpu, irp, c.return_address(), finished))
            {
                c.deferred = true;
            }

            return result;
        }

        uint64_t iof_complete_request(api_call& c)
        {
            return complete_request(c, c.arg(0), 0);
        }

        // The dispatch routine of the devices the plug and play manager enumerates itself (kernel_pnp.cpp), which are
        // at the bottom of a driver's device stack. It answers the plug and play and power requests that reach it the
        // way the root bus does; what nobody answered keeps the status it came with, which is "not supported".
        uint64_t iop_pnp_dispatch(api_call& c)
        {
            auto& k = c.kernel;
            const auto device = c.arg(0);
            const auto irp = c.arg(1);
            const auto stack = k.read<uint64_t>(irp + irp_layout::current_stack_location);
            const auto major = k.read<uint8_t>(stack + io_stack_location_layout::major_function);
            const auto minor = k.read<uint8_t>(stack + io_stack_location_layout::minor_function);
            const auto parameter = k.read<uint64_t>(stack + io_stack_location_layout::parameters);
            const auto node = k.device_nodes.find(device);

            auto result = k.read<int32_t>(irp + irp_layout::io_status);
            auto information = k.read<uint64_t>(irp + irp_layout::io_status_information);

            k.log().log(
                "Request to the bus of the device: major 0x%02X, minor 0x%02X, parameter 0x%" PRIx64 "\n",
                major,
                minor,
                parameter
            );

            // A string for the caller to keep and free.
            const auto pool_string = [&](const std::u16string& text) {
                const auto buffer = k.allocate((text.size() + 2) * 2);
                k.win_emu.memory.write_memory(buffer, text.data(), text.size() * 2);

                return buffer;
            };

            if (major == irp_mj_power)
            {
                // The device is on, and stays so.
                result = status_success;
            }
            else if (major == irp_mj_pnp)
            {
                switch (minor)
                {
                case irp_mn_query_device_relations:
                    // TargetDeviceRelation: the device itself.
                    if (static_cast<uint32_t>(parameter) == 4)
                    {
                        const auto relations = k.allocate(16);
                        k.write<uint32_t>(relations, 1);
                        k.write<uint64_t>(relations + 8, device);
                        information = relations;
                        result = status_success;
                    }

                    break;

                case irp_mn_query_capabilities:
                    if (parameter)
                    {
                        // DEVICE_CAPABILITIES: on in S0 and off in every other system state, no address, no slot
                        // number, and found and installed without anyone being asked.
                        constexpr uint32_t unique_id = 0x40;
                        constexpr uint32_t silent_install = 0x80;
                        constexpr uint32_t surprise_removal_ok = 0x200;

                        k.write<uint32_t>(
                            parameter + 0x4,
                            k.read<uint32_t>(parameter + 0x4) | unique_id | silent_install | surprise_removal_ok
                        );

                        k.write<uint32_t>(parameter + 0x8, 0xFFFFFFFF);
                        k.write<uint32_t>(parameter + 0xC, 0xFFFFFFFF);

                        for (uint64_t state = 0; state < 7; ++state)
                        {
                            k.write<uint32_t>(parameter + 0x10 + state * 4, state == 1 ? 1U : 4U);
                        }

                        result = status_success;
                    }

                    break;

                case irp_mn_query_resources:
                case irp_mn_query_resource_requirements:
                    information = 0;
                    result = status_success;
                    break;

                case irp_mn_query_id:
                    if (node != k.device_nodes.end())
                    {
                        const auto& instance = node->second.instance;
                        const auto separator = instance.find_last_of(u'\\');
                        const auto id_type = static_cast<uint32_t>(parameter);

                        if (id_type == 0)
                        {
                            information = pool_string(instance.substr(0, separator));
                            result = status_success;
                        }
                        else if (id_type == 1)
                        {
                            information = pool_string(instance.substr(0, separator));
                            result = status_success;
                        }
                        else if (id_type == 3)
                        {
                            information = pool_string(instance.substr(separator + 1));
                            result = status_success;
                        }
                    }

                    break;

                default:
                    // Starting, stopping and removing the device are the driver's business; the bus agrees.
                    if (minor <= 0x06 || minor == irp_mn_device_usage_notification || minor == irp_mn_surprise_removal)
                    {
                        result = status_success;
                    }

                    break;
                }
            }
            else if (major != irp_mj_system_control)
            {
                result = status_invalid_device_request;
                information = 0;
            }

            k.write<int32_t>(irp + irp_layout::io_status, result);
            k.write<uint64_t>(irp + irp_layout::io_status_information, information);

            return complete_request(c, irp, status(result));
        }

        // A device interface is a name under which a device is found by what it does. The name is made from the
        // device's instance and the interface's GUID, and is a symbolic link to the device while the interface is on.
        uint64_t io_register_device_interface(api_call& c)
        {
            auto& k = c.kernel;
            const auto node = k.device_nodes.find(c.arg(0));

            if (node == k.device_nodes.end() || !c.arg(1) || !c.arg(3))
            {
                return status(status_invalid_device_request);
            }

            std::array<uint8_t, 16> guid{};
            k.win_emu.memory.read_memory(c.arg(1), guid.data(), guid.size());

            std::array<char, 64> text{};

            snprintf(
                text.data(),
                text.size(),
                "{%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
                guid[3],
                guid[2],
                guid[1],
                guid[0],
                guid[5],
                guid[4],
                guid[7],
                guid[6],
                guid[8],
                guid[9],
                guid[10],
                guid[11],
                guid[12],
                guid[13],
                guid[14],
                guid[15]
            );

            auto name = u"\\??\\" + node->second.instance + u"#" + u8_to_u16(text.data());
            std::ranges::replace(name.begin() + 4, name.end(), u'\\', u'#');

            if (const auto reference = c.arg(2) ? k.read_unicode_string(c.arg(2)) : std::u16string{};
                !reference.empty())
            {
                name += u"\\" + reference;
            }

            const auto bytes = static_cast<uint16_t>(name.size() * 2);
            const auto buffer = k.allocate(bytes + 2);

            k.win_emu.memory.write_memory(buffer, name.data(), bytes);
            k.write<uint16_t>(c.arg(3) + unicode_string_layout::length, bytes);
            k.write<uint16_t>(c.arg(3) + unicode_string_layout::maximum_length, static_cast<uint16_t>(bytes + 2));
            k.write<uint64_t>(c.arg(3) + unicode_string_layout::buffer, buffer);
            k.device_interfaces[to_lower(name)] = node->first;
            k.log().info("Driver registered the device interface %s\n", u16_to_u8(name).c_str());

            return status(status_success);
        }

        uint64_t io_set_device_interface_state(api_call& c)
        {
            auto& k = c.kernel;
            const auto name = k.read_unicode_string(c.arg(0));
            const auto interface = k.device_interfaces.find(to_lower(name));

            if (interface == k.device_interfaces.end())
            {
                return status(status_object_name_not_found);
            }

            const auto link = impl::normalize_link(name);

            if (c.arg(1) & 0xFF)
            {
                k.symbolic_links[link] = k.devices.at(interface->second).name;
            }
            else
            {
                k.symbolic_links.erase(link);
            }

            return status(status_success);
        }

        // IoGetDeviceProperty: what the plug and play manager knows of a device it enumerated. The device here is one
        // of the root bus that was installed for the driver's service, a system device.
        uint64_t io_get_device_property(api_call& c)
        {
            auto& k = c.kernel;
            const auto node = k.device_nodes.find(c.arg(0));

            if (node == k.device_nodes.end())
            {
                return status(status_invalid_device_request);
            }

            const auto& instance = node->second.instance;
            const auto separator = instance.find_last_of(u'\\');
            const std::u16string system_class = u"{4d36e97d-e325-11ce-bfc1-08002be10318}";

            std::vector<std::byte> data{};

            const auto text = [&](const std::u16string_view value, const size_t terminators = 1) {
                data.assign((value.size() + terminators) * 2, std::byte{});
                memcpy(data.data(), value.data(), value.size() * 2);
            };

            const auto number = [&](const uint32_t value) {
                data.resize(sizeof(value));
                memcpy(data.data(), &value, sizeof(value));
            };

            switch (static_cast<uint32_t>(c.arg(1)))
            {
            case 0: // DevicePropertyDeviceDescription
                text(node->second.service);
                break;

            case 1: // DevicePropertyHardwareID, a list of strings
                text(instance.substr(0, separator), 2);
                break;

            case 5: // DevicePropertyClassName
                text(u"System");
                break;

            case 6: // DevicePropertyClassGuid
                text(system_class);
                break;

            case 7: // DevicePropertyDriverKeyName
                text(system_class + u"\\" + instance.substr(separator + 1));
                break;

            case 8: // DevicePropertyManufacturer
                text(u"(Standard system devices)");
                break;

            case 11: // DevicePropertyPhysicalDeviceObjectName
                text(k.devices.at(node->first).name);
                break;

            case 15: // DevicePropertyEnumeratorName
                text(u"ROOT");
                break;

            case 18: // DevicePropertyInstallState: installed
                number(0);
                break;

            case 19: // DevicePropertyRemovalPolicy: the device is not expected to be removed
                number(1);
                break;

            case 22: // DevicePropertyContainerID: the computer itself
                text(u"{00000000-0000-0000-ffff-ffffffffffff}");
                break;

            default:
                // The root bus has no bus type, number or address, and nobody set the rest.
                write_out<uint32_t>(c, c.arg(4), 0);
                return status(status_object_name_not_found);
            }

            write_out<uint32_t>(c, c.arg(4), static_cast<uint32_t>(data.size()));

            if (static_cast<uint32_t>(c.arg(2)) < data.size() || !c.arg(3))
            {
                return status(status_buffer_too_small);
            }

            c.win_emu.memory.write_memory(c.arg(3), data.data(), data.size());

            return status(status_success);
        }

        // IoOpenDeviceRegistryKey: the key of the device ("Device Parameters" under its instance in Enum) or the key
        // of its driver (under its class), where a driver keeps the settings of one device. The keys are made when
        // they are first asked for, as the installation of the device makes them on Windows.
        uint64_t io_open_device_registry_key(api_call& c)
        {
            constexpr uint32_t plugplay_regkey_device = 1;
            constexpr uint32_t plugplay_regkey_driver = 2;
            constexpr uint32_t plugplay_regkey_current_hwprofile = 4;

            auto& k = c.kernel;
            const auto node = k.device_nodes.find(c.arg(0));

            if (node == k.device_nodes.end())
            {
                return status(status_invalid_device_request);
            }

            const auto type = static_cast<uint32_t>(c.arg(1));

            if (!c.arg(3) || (type & (plugplay_regkey_device | plugplay_regkey_driver)) == 0)
            {
                return status(status_invalid_parameter);
            }

            const auto& instance = node->second.instance;
            std::u16string path = u"\\Registry\\Machine\\System\\CurrentControlSet";

            if ((type & plugplay_regkey_current_hwprofile) != 0)
            {
                path += u"\\Hardware Profiles\\Current\\System\\CurrentControlSet";
            }

            path += (type & plugplay_regkey_device) != 0 ? u"\\Enum\\" + instance + u"\\Device Parameters"
                                                         : u"\\Control\\Class\\{4d36e97d-e325-11ce-bfc1-08002be10318}\\"
                    + instance.substr(instance.find_last_of(u'\\') + 1);

            auto& registry = c.win_emu.registry;
            auto key = registry.get_key(utils::path_key{std::filesystem::path{path}});

            if (!key && !registry.profile_mode())
            {
                key = registry.create_key(std::filesystem::path{path});
            }

            if (!key)
            {
                return status(status_object_name_not_found);
            }

            const auto key_handle = c.win_emu.process.registry_keys.store(std::move(*key));
            k.write<uint64_t>(c.arg(3), key_handle.bits);

            return status(status_success);
        }

        // The properties of the unified property model, by key (a GUID and a number). A device has the ones that were
        // set on it.
        std::optional<std::pair<uint64_t, std::array<uint8_t, 20>>> device_property_key(api_call& c)
        {
            if (!c.kernel.device_nodes.contains(c.arg(0)) || !c.arg(1))
            {
                return std::nullopt;
            }

            std::array<uint8_t, 20> key{};
            c.win_emu.memory.read_memory(c.arg(1), key.data(), key.size());

            return std::pair{c.arg(0), key};
        }

        uint64_t io_set_device_property_data(api_call& c)
        {
            const auto key = device_property_key(c);

            if (!key)
            {
                return status(status_invalid_device_request);
            }

            // A property is deleted by setting it to nothing (DEVPROP_TYPE_EMPTY).
            const auto type = static_cast<uint32_t>(c.arg(4));
            const auto size = static_cast<uint32_t>(c.arg(5));

            if (!type || !c.arg(6))
            {
                c.kernel.device_properties.erase(*key);
                return status(status_success);
            }

            c.kernel.device_properties[*key] = impl::device_property{
                .type = type,
                .data = c.win_emu.memory.read_memory(c.arg(6), size),
            };

            return status(status_success);
        }

        uint64_t io_get_device_property_data(api_call& c)
        {
            const auto key = device_property_key(c);

            if (!key)
            {
                return status(status_invalid_device_request);
            }

            const auto property = c.kernel.device_properties.find(*key);

            if (property == c.kernel.device_properties.end())
            {
                return status(status_not_found);
            }

            const auto& value = property->second;
            write_out<uint32_t>(c, c.arg(6), static_cast<uint32_t>(value.data.size()));
            write_out<uint32_t>(c, c.arg(7), value.type);

            if (static_cast<uint32_t>(c.arg(4)) < value.data.size() || !c.arg(5))
            {
                return status(status_buffer_too_small);
            }

            c.win_emu.memory.write_memory(c.arg(5), value.data.data(), value.data.size());

            return status(status_success);
        }

        // A string a kernel routine handed out is the pool's; one of ntdll's routines is the process heap's.
        uint64_t rtl_free_unicode_string(api_call& c)
        {
            auto& k = c.kernel;
            const auto buffer = c.arg(0) ? k.read<uint64_t>(c.arg(0) + unicode_string_layout::buffer) : 0;

            if (buffer && k.pool_blocks.contains(buffer))
            {
                k.free(buffer);
                k.write<uint64_t>(c.arg(0), 0);
                k.write<uint64_t>(c.arg(0) + unicode_string_layout::buffer, 0);

                return 0;
            }

            const auto ntdll_routine = k.find_ntdll_export("RtlFreeUnicodeString");

            return ntdll_routine ? call_and_return(c, ntdll_routine, {c.arg(0)}) : 0;
        }

        uint64_t iop_invalid_device_request(api_call& c)
        {
            const auto irp = c.arg(1);
            c.kernel.write<uint64_t>(irp + irp_layout::io_status, status(status_invalid_device_request));
            c.kernel.write<uint64_t>(irp + irp_layout::io_status_information, 0);

            return complete_request(c, irp, status(status_invalid_device_request));
        }

        // Requests the I/O manager builds for a driver. The manager owns such a request: once it is completed, and no
        // completion routine has kept it, the manager delivers the answer and frees the request (finish_built_irp).
        uint64_t begin_built_request(
            api_call& c,
            const uint64_t device,
            const uint8_t major,
            const uint64_t event,
            const uint64_t status_block
        )
        {
            auto& k = c.kernel;

            const auto irp = k.create_irp(
                static_cast<uint8_t>(k.read<int8_t>(device + device_object_layout::stack_size))
            );

            k.write<uint64_t>(irp + irp_layout::thread, k.thread_object(c.thread_id()));
            k.write<uint64_t>(irp + irp_layout::user_iosb, status_block);
            k.write<uint64_t>(irp + irp_layout::user_event, event);
            k.write<uint8_t>(k.next_stack_location(irp) + io_stack_location_layout::major_function, major);
            k.built_irps.insert(irp);

            return irp;
        }

        // The request's buffer as a device that does buffered I/O has it: a copy in system space of what goes in,
        // which is copied to where the answer goes when the request is completed.
        void buffer_built_request(
            api_call& c,
            const uint64_t irp,
            const uint64_t input,
            const uint32_t input_length,
            const uint32_t size,
            const uint64_t output
        )
        {
            auto& k = c.kernel;
            const auto buffer = k.allocate(size);

            if (input && input_length)
            {
                const auto data = c.win_emu.memory.read_memory(input, std::min(input_length, size));
                c.win_emu.memory.write_memory(buffer, data.data(), data.size());
            }

            k.write<uint64_t>(irp + irp_layout::system_buffer, buffer);
            k.write<uint64_t>(irp + irp_layout::user_buffer, output);

            k.write<uint32_t>(
                irp + irp_layout::flags, irp_buffered_io | irp_deallocate_buffer | (output ? irp_input_operation : 0)
            );
        }

        // The request's buffer as a device that does direct I/O has it: described by a memory descriptor list.
        void map_built_request(api_call& c, const uint64_t irp, const uint64_t buffer, const uint32_t length)
        {
            auto& k = c.kernel;
            const auto size = mdl_layout::header_size + 8 * (((buffer & 0xFFF) + length + 0xFFF) >> 12);
            const auto mdl = k.allocate(size);

            k.write<uint16_t>(mdl + mdl_layout::size_field, static_cast<uint16_t>(size));
            k.write<uint16_t>(mdl + mdl_layout::mdl_flags, mdl_mapped_to_system_va);
            k.write<uint64_t>(mdl + mdl_layout::process, k.current_process);
            k.write<uint64_t>(mdl + mdl_layout::mapped_system_va, buffer);
            k.write<uint64_t>(mdl + mdl_layout::start_va, buffer & ~uint64_t{0xFFF});
            k.write<uint32_t>(mdl + mdl_layout::byte_count, length);
            k.write<uint32_t>(mdl + mdl_layout::byte_offset, static_cast<uint32_t>(buffer & 0xFFF));
            k.write<uint64_t>(irp + irp_layout::mdl_address, mdl);
        }

        // IoBuildSynchronousFsdRequest and IoBuildAsynchronousFsdRequest: a read, a write, or a request without a
        // buffer (plug and play, flush, shutdown).
        uint64_t build_fsd_request(api_call& c, const uint64_t event, const uint64_t status_block)
        {
            auto& k = c.kernel;
            const auto major = static_cast<uint8_t>(c.arg(0));
            const auto device = c.arg(1);
            const auto buffer = c.arg(2);
            const auto length = static_cast<uint32_t>(c.arg(3));
            const auto irp = begin_built_request(c, device, major, event, status_block);

            if (major != irp_mj_read && major != irp_mj_write)
            {
                return irp;
            }

            // Parameters.Read and Parameters.Write: Length, Key, ByteOffset
            const auto stack = k.next_stack_location(irp);
            k.write<uint32_t>(stack + io_stack_location_layout::parameters, length);

            k.write<uint64_t>(
                stack + io_stack_location_layout::parameters + 0x10, c.arg(4) ? k.read<uint64_t>(c.arg(4)) : 0
            );

            const auto device_flags = k.read<uint32_t>(device + device_object_layout::flags);

            if ((device_flags & do_buffered_io) != 0)
            {
                if (length)
                {
                    const auto write = major == irp_mj_write;
                    buffer_built_request(c, irp, write ? buffer : 0, length, length, write ? 0 : buffer);
                }
            }
            else if ((device_flags & do_direct_io) != 0)
            {
                if (buffer && length)
                {
                    map_built_request(c, irp, buffer, length);
                }
            }
            else
            {
                k.write<uint64_t>(irp + irp_layout::user_buffer, buffer);
            }

            return irp;
        }

        uint64_t io_build_synchronous_fsd_request(api_call& c)
        {
            return build_fsd_request(c, c.arg(5), c.arg(6));
        }

        uint64_t io_build_asynchronous_fsd_request(api_call& c)
        {
            return build_fsd_request(c, 0, c.arg(5));
        }

        uint64_t io_build_device_io_control_request(api_call& c)
        {
            auto& k = c.kernel;
            const auto code = static_cast<uint32_t>(c.arg(0));
            const auto device = c.arg(1);
            const auto input = c.arg(2);
            const auto input_length = static_cast<uint32_t>(c.arg(3));
            const auto output = c.arg(4);
            const auto output_length = static_cast<uint32_t>(c.arg(5));
            const auto major = (c.arg(6) & 0xFF) != 0 ? irp_mj_internal_device_control : irp_mj_device_control;
            const auto irp = begin_built_request(c, device, major, c.arg(7), c.arg(8));

            const auto stack = k.next_stack_location(irp);
            k.write<uint32_t>(stack + io_stack_location_layout::output_buffer_length, output_length);
            k.write<uint32_t>(stack + io_stack_location_layout::input_buffer_length, input_length);
            k.write<uint32_t>(stack + io_stack_location_layout::io_control_code, code);

            switch (ioctl_method(code))
            {
            case method_buffered:
                if (const auto size = std::max(input_length, output_length))
                {
                    buffer_built_request(c, irp, input, input_length, size, output);
                }

                break;

            case method_in_direct:
            case method_out_direct:
                if (input && input_length)
                {
                    buffer_built_request(c, irp, input, input_length, input_length, 0);
                }

                if (output && output_length)
                {
                    map_built_request(c, irp, output, output_length);
                }

                break;

            default:
                k.write<uint64_t>(stack + io_stack_location_layout::type3_input_buffer, input);
                k.write<uint64_t>(irp + irp_layout::user_buffer, output);
                break;
            }

            return irp;
        }

        uint64_t io_allocate_irp(api_call& c)
        {
            return c.kernel.create_irp(static_cast<uint8_t>(c.arg(0)));
        }

        uint64_t io_free_irp(api_call& c)
        {
            c.kernel.free_irp(c.arg(0));
            return 0;
        }

        void reset_irp(api_call& c, const uint64_t irp, const uint8_t stack_count)
        {
            const auto size = irp_layout::size + std::max<uint8_t>(stack_count, 1) * io_stack_location_layout::size;
            const std::vector<std::byte> zeros(static_cast<size_t>(size));

            c.win_emu.memory.write_memory(irp, zeros.data(), zeros.size());
            c.kernel.write<uint16_t>(irp + irp_layout::type, io_type_irp);
            c.kernel.write<uint16_t>(irp + irp_layout::size_field, static_cast<uint16_t>(size));
            c.kernel.write<uint8_t>(irp + irp_layout::stack_count, stack_count);
            c.kernel.write<uint8_t>(irp + irp_layout::current_location, static_cast<uint8_t>(stack_count + 1));
            c.kernel.write<uint64_t>(irp + irp_layout::current_stack_location, irp + size);
            c.kernel.write<uint64_t>(irp + irp_layout::thread_list_entry, irp + irp_layout::thread_list_entry);
            c.kernel.write<uint64_t>(irp + irp_layout::thread_list_entry + 8, irp + irp_layout::thread_list_entry);
        }

        uint64_t io_initialize_irp(api_call& c)
        {
            reset_irp(c, c.arg(0), static_cast<uint8_t>(c.arg(2)));
            return 0;
        }

        uint64_t io_reuse_irp(api_call& c)
        {
            const auto irp = c.arg(0);
            reset_irp(c, irp, c.kernel.read<uint8_t>(irp + irp_layout::stack_count));
            c.kernel.write<uint64_t>(irp + irp_layout::io_status, c.arg(1));

            return 0;
        }

        uint64_t io_set_completion_routine_ex(api_call& c)
        {
            const auto stack = c.kernel.next_stack_location(c.arg(1));
            uint8_t control = 0;

            control |= c.arg(4) ? 0x40 : 0; // SL_INVOKE_ON_SUCCESS
            control |= c.arg(5) ? 0x80 : 0; // SL_INVOKE_ON_ERROR
            control |= c.arg(6) ? 0x20 : 0; // SL_INVOKE_ON_CANCEL

            c.kernel.write<uint64_t>(stack + io_stack_location_layout::completion_routine, c.arg(2));
            c.kernel.write<uint64_t>(stack + io_stack_location_layout::context, c.arg(3));
            c.kernel.write<uint8_t>(stack + io_stack_location_layout::control, control);

            return status(status_success);
        }

        uint64_t io_allocate_mdl(api_call& c)
        {
            auto& k = c.kernel;
            const auto address = c.arg(0);
            const auto length = static_cast<uint32_t>(c.arg(1));
            const auto pages = ((address & 0xFFF) + length + 0xFFF) >> 12;
            const auto size = mdl_layout::header_size + pages * 8;
            const auto mdl = k.allocate(size);

            k.write<uint16_t>(mdl + mdl_layout::size_field, static_cast<uint16_t>(size));
            k.write<uint64_t>(mdl + mdl_layout::start_va, address & ~uint64_t{0xFFF});
            k.write<uint32_t>(mdl + mdl_layout::byte_offset, static_cast<uint32_t>(address & 0xFFF));
            k.write<uint32_t>(mdl + mdl_layout::byte_count, length);
            k.write<uint64_t>(mdl + mdl_layout::process, k.current_process);

            if (const auto irp = c.arg(4))
            {
                if (!c.arg(2))
                {
                    k.write<uint64_t>(irp + irp_layout::mdl_address, mdl);
                }
                else
                {
                    auto link = irp + irp_layout::mdl_address;

                    while (const auto next = k.read<uint64_t>(link))
                    {
                        link = next + mdl_layout::next;
                    }

                    k.write<uint64_t>(link, mdl);
                }
            }

            return mdl;
        }

        uint64_t map_mdl(api_call& c, const uint64_t mdl, const uint16_t flag)
        {
            auto& k = c.kernel;

            const auto address = k.read<uint64_t>(mdl + mdl_layout::start_va)
                + k.read<uint32_t>(mdl + mdl_layout::byte_offset);

            k.write<uint64_t>(mdl + mdl_layout::mapped_system_va, address);

            k.write<uint16_t>(
                mdl + mdl_layout::mdl_flags, static_cast<uint16_t>(k.read<uint16_t>(mdl + mdl_layout::mdl_flags) | flag)
            );

            return address;
        }

        uint64_t mm_map_locked_pages(api_call& c)
        {
            return map_mdl(c, c.arg(0), mdl_mapped_to_system_va);
        }

        // What ExRaiseStatus does for a routine of the kernel: the exception reaches the caller's handlers. It is
        // raised in the caller's frame, as if the routine had returned there.
        uint64_t raise_in_caller(api_call& c, const ntstatus code)
        {
            const auto stack = c.cpu.reg(x86_register::rsp);
            const auto return_address = c.kernel.read<uint64_t>(stack);

            CONTEXT64 context{};
            context.ContextFlags = CONTEXT64_ALL;
            cpu_context::save(c.cpu, context);
            context.Rip = return_address;
            context.Rsp = stack + 8;

            EMU_EXCEPTION_RECORD<EmulatorTraits<Emu64>> record{};
            record.ExceptionCode = static_cast<DWORD>(code);
            record.ExceptionAddress = return_address;
            c.deferred = true;

            if (c.win_emu.debugger().is_attached())
            {
                cpu_context::restore(c.cpu, context, false);

                if (report_exception_to_debugger(c.win_emu, c.vcpu, record, true))
                {
                    return 0;
                }
            }

            dispatch_exception_record(c.win_emu, c.vcpu, record, context);

            return 0;
        }

        // The frames of the pages an MDL describes, into its array of page frame numbers: false when a page is not
        // mapped, or cannot be written and the access writes.
        bool fill_mdl_frames(api_call& c, const uint64_t mdl, const bool write)
        {
            auto& k = c.kernel;
            constexpr uint64_t page = 0x1000;

            const auto start = k.read<uint64_t>(mdl + mdl_layout::start_va);

            const auto length = uint64_t{k.read<uint32_t>(mdl + mdl_layout::byte_offset)}
                + k.read<uint32_t>(mdl + mdl_layout::byte_count);

            for (uint64_t i = 0; i < (length + page - 1) / page; ++i)
            {
                const auto frame = k.frame_for_access(start + i * page, write);

                if (!frame)
                {
                    return false;
                }

                k.write<uint64_t>(mdl + mdl_layout::header_size + i * 8, *frame);
            }

            return true;
        }

        // (LowAddress, HighAddress, SkipBytes, TotalBytes[, CacheType, Flags]): pages of memory that no address maps
        // yet, which are pool here, on frames between the two physical addresses.
        uint64_t mm_allocate_pages_for_mdl(api_call& c)
        {
            auto& k = c.kernel;

            constexpr uint64_t page = 0x1000;
            constexpr uint16_t mdl_pages_locked = 0x2;

            const auto length = (c.arg(3) + page - 1) & ~(page - 1);

            if (!length || length > 0x10000000)
            {
                return 0;
            }

            const auto pages = length / page;
            const auto size = mdl_layout::header_size + pages * 8;
            const auto memory = k.allocate(static_cast<size_t>(length + page));
            const auto start = (memory + page - 1) & ~(page - 1);

            k.assign_contiguous_frames(start, pages, c.arg(0), c.arg(1), 0);

            const auto mdl = k.allocate(static_cast<size_t>(size));
            k.write<uint16_t>(mdl + mdl_layout::size_field, static_cast<uint16_t>(size));
            k.write<uint16_t>(mdl + mdl_layout::mdl_flags, mdl_pages_locked);
            k.write<uint64_t>(mdl + mdl_layout::start_va, start);
            k.write<uint32_t>(mdl + mdl_layout::byte_count, static_cast<uint32_t>(length));

            fill_mdl_frames(c, mdl, false);
            k.page_lists.emplace(mdl, memory);

            return mdl;
        }

        // (MemoryDescriptorList, AccessMode, Operation): the frames of the pages, which stay where they are. A page
        // that is not there, or that the access would write and cannot be written, raises an access violation.
        uint64_t mm_probe_and_lock_pages(api_call& c)
        {
            auto& k = c.kernel;

            constexpr uint16_t mdl_pages_locked = 0x2;
            constexpr uint16_t mdl_write_operation = 0x80;
            constexpr uint32_t io_read_access = 0;
            constexpr uint8_t user_mode = 1;

            const auto mdl = c.arg(0);
            const auto write = static_cast<uint32_t>(c.arg(2)) != io_read_access;
            const auto start = k.read<uint64_t>(mdl + mdl_layout::start_va);

            const auto end = start + k.read<uint32_t>(mdl + mdl_layout::byte_offset)
                + k.read<uint32_t>(mdl + mdl_layout::byte_count);

            if ((static_cast<uint8_t>(c.arg(1)) == user_mode && end > user_probe_address)
                || !fill_mdl_frames(c, mdl, write))
            {
                return raise_in_caller(c, status_access_violation);
            }

            const auto flags = k.read<uint16_t>(mdl + mdl_layout::mdl_flags) | mdl_pages_locked
                | (write ? mdl_write_operation : 0);

            k.write<uint16_t>(mdl + mdl_layout::mdl_flags, static_cast<uint16_t>(flags));
            k.write<uint64_t>(mdl + mdl_layout::process, start < system_range_start ? k.current_process : 0);

            return 0;
        }

        uint64_t mm_unlock_pages(api_call& c)
        {
            auto& k = c.kernel;
            constexpr uint16_t mdl_pages_locked = 0x2;

            const auto mdl = c.arg(0);
            const auto flags = k.read<uint16_t>(mdl + mdl_layout::mdl_flags);
            const auto mapping = (flags & mdl_source_is_nonpaged_pool) == 0 ? mdl_mapped_to_system_va : 0;

            k.write<uint16_t>(
                mdl + mdl_layout::mdl_flags, static_cast<uint16_t>(flags & ~(mdl_pages_locked | mapping))
            );

            return 0;
        }

        uint64_t mm_unmap_locked_pages(api_call& c)
        {
            auto& k = c.kernel;
            const auto mdl = c.arg(1);

            if (c.arg(0) >= system_range_start)
            {
                const auto flags = k.read<uint16_t>(mdl + mdl_layout::mdl_flags);
                k.write<uint16_t>(mdl + mdl_layout::mdl_flags, static_cast<uint16_t>(flags & ~mdl_mapped_to_system_va));
            }

            return 0;
        }

        // MmAllocateIndependentPages: whole pages of their own, outside the pool, which drivers can make executable
        // with MmSetPageProtection. The kernel takes them from its page table entries for the system, as it does the
        // space of driver images.
        uint64_t mm_allocate_independent_pages(api_call& c)
        {
            auto& k = c.kernel;
            constexpr uint64_t page = 0x1000;

            const auto length = (c.arg(0) + page - 1) & ~(page - 1);

            if (!length || length > 0x10000000)
            {
                return 0;
            }

            const auto base = k.reserve_image_range(static_cast<size_t>(length));

            if (!k.kernel_memory().allocate_memory(base, static_cast<size_t>(length), memory_permission::read_write))
            {
                return 0;
            }

            k.independent_pages.emplace(base, length);

            return base;
        }

        uint64_t mm_free_independent_pages(api_call& c)
        {
            auto& k = c.kernel;

            if (const auto entry = k.independent_pages.find(c.arg(0)); entry != k.independent_pages.end())
            {
                k.kernel_memory().release_memory(entry->first, static_cast<size_t>(entry->second));
                k.independent_pages.erase(entry);
            }

            return 0;
        }

        // MmSetPageProtection: for independent pages only. Under memory integrity the hypervisor makes no page of a
        // driver's executable, so asking for that fails.
        uint64_t mm_set_page_protection(api_call& c)
        {
            auto& k = c.kernel;
            const auto address = c.arg(0);
            const auto length = c.arg(1);
            const auto protection = try_map_nt_to_emulator_protection(static_cast<uint32_t>(c.arg(2)));
            const auto block = k.independent_pages.upper_bound(address);

            if (!protection || !length || block == k.independent_pages.begin())
            {
                return 0;
            }

            const auto& [base, size] = *std::prev(block);

            if (address - base >= size || length > size - (address - base)
                || (k.win_emu.has_secure_platform() && is_executable(protection->common)))
            {
                return 0;
            }

            return k.kernel_memory().protect_memory(address, static_cast<size_t>(length), *protection) ? 1 : 0;
        }

        // MmProtectMdlSystemAddress(Mdl, NewProtect): the protection of the system address the MDL is mapped at.
        // An injector asks for this after mapping pages it is about to write code into and then run.
        uint64_t mm_protect_mdl_system_address(api_call& c)
        {
            auto& k = c.kernel;
            const auto mdl = c.arg(0);
            const auto address = k.read<uint64_t>(mdl + mdl_layout::mapped_system_va);

            const auto length = uint64_t{k.read<uint32_t>(mdl + mdl_layout::byte_offset)}
                + k.read<uint32_t>(mdl + mdl_layout::byte_count);

            const auto protection = try_map_nt_to_emulator_protection(static_cast<uint32_t>(c.arg(1)));

            if (!address || !length || !protection)
            {
                return status(status_invalid_parameter);
            }

            // With memory integrity on, no page the kernel maps for a driver becomes executable.
            if (k.win_emu.has_secure_platform() && is_executable(protection->common))
            {
                return status(status_invalid_parameter);
            }

            const auto first = address & ~uint64_t{0xFFF};
            const auto last = (address + length + 0xFFF) & ~uint64_t{0xFFF};

            const auto protected_pages = k.kernel_memory().protect_memory(
                first, static_cast<size_t>(last - first), *protection
            );

            return status(protected_pages ? status_success : status_invalid_parameter);
        }

        uint64_t mm_free_pages_from_mdl(api_call& c)
        {
            auto& k = c.kernel;

            if (const auto entry = k.page_lists.find(c.arg(0)); entry != k.page_lists.end())
            {
                k.free(entry->second);
                k.page_lists.erase(entry);
            }

            return 0;
        }

        uint64_t mm_build_mdl_for_non_paged_pool(api_call& c)
        {
            fill_mdl_frames(c, c.arg(0), false);
            c.kernel.write<uint64_t>(c.arg(0) + mdl_layout::process, 0);
            map_mdl(c, c.arg(0), mdl_source_is_nonpaged_pool);

            return 0;
        }

        uint64_t mm_is_address_valid(api_call& c)
        {
            return c.kernel.is_address_valid(c.arg(0)) ? 1 : 0;
        }

        // (BaseAddress): where the current address space maps it in physical memory, 0 when it does not. Windows finds
        // the entries from the low 48 bits of the address alone, so the others do not matter.
        uint64_t mm_get_physical_address(api_call& c)
        {
            const auto address = c.arg(0) & 0x0000FFFFFFFFFFFFULL;
            const auto canonical = (address & (1ULL << 47)) != 0 ? address | 0xFFFF000000000000ULL : address;

            return c.kernel.translate(c.kernel.current_directory(), canonical).value_or(0);
        }

        uint64_t mm_get_virtual_for_physical(api_call& c)
        {
            return c.kernel.virtual_for_physical(c.arg(0));
        }

        // An array of PHYSICAL_MEMORY_RANGE in pool, one for each run of memory and an empty one at the end, which the
        // caller frees.
        uint64_t mm_get_physical_memory_ranges(api_call& c)
        {
            auto& k = c.kernel;
            constexpr uint64_t range_size = 0x10;

            const auto& runs = physical_memory::runs;
            const auto ranges = k.allocate(static_cast<size_t>((runs.size() + 1) * range_size));

            for (size_t i = 0; i < runs.size(); ++i)
            {
                k.write<uint64_t>(ranges + i * range_size, runs.at(i).base_page << 12);
                k.write<uint64_t>(ranges + i * range_size + 8, runs.at(i).page_count << 12);
            }

            k.write<uint64_t>(ranges + runs.size() * range_size, 0);
            k.write<uint64_t>(ranges + runs.size() * range_size + 8, 0);

            return ranges;
        }

        // MiCheckPhysicalAddressRange: the range ends inside what the processor can address. The vendor of the
        // processor is Intel, so no range of addresses is held back below 1 TB.
        bool is_physical_range_valid(const uint64_t start, const uint64_t size)
        {
            constexpr uint64_t highest_page_address = ((1ULL << cpu_profile::physical_address_bits) - 1) & ~0xFFFULL;
            const auto end = start + size;

            return end > start && ((end - 1) & ~0xFFFULL) <= highest_page_address;
        }

        // (FromProcess, FromAddress, ToProcess, ToAddress, BufferSize, PreviousMode, ReturnSize). The emulator runs one
        // process with memory of its own; the other processes the machine shows have none, and a copy that names one of
        // them transfers nothing, as a copy from a process whose pages are gone does on Windows.
        uint64_t mm_copy_virtual_memory(api_call& c)
        {
            auto& k = c.kernel;
            const auto from_address = c.arg(1);
            const auto to_address = c.arg(3);
            const auto size = c.arg(4);
            const auto return_size = c.arg(6);

            const auto is_emulated_process = [&](const uint64_t process) {
                return process != 0
                    && k.read<uint64_t>(process + eprocess_layout::unique_process_id) == c.win_emu.process.process_id;
            };

            if (return_size)
            {
                k.write<uint64_t>(return_size, 0);
            }

            if (size == 0)
            {
                return status(status_success);
            }

            if (!is_emulated_process(c.arg(0)) || !is_emulated_process(c.arg(2)))
            {
                return status(status_partial_copy);
            }

            constexpr uint64_t page = 0x1000;

            const scoped_kernel_access kernel_access{c.win_emu.memory, true};
            std::vector<std::byte> buffer(static_cast<size_t>(std::min<uint64_t>(size, page)));
            uint64_t done = 0;

            while (done < size)
            {
                const auto chunk = static_cast<size_t>(
                    std::min<uint64_t>(size - done, page - ((from_address + done) & (page - 1)))
                );

                if (!c.win_emu.memory.try_read_memory(from_address + done, buffer.data(), chunk))
                {
                    if (return_size)
                    {
                        k.write<uint64_t>(return_size, done);
                    }

                    return status(status_partial_copy);
                }

                c.win_emu.memory.write_memory(to_address + done, buffer.data(), chunk);
                done += chunk;
            }

            if (return_size)
            {
                k.write<uint64_t>(return_size, done);
            }

            return status(status_success);
        }

        // (TargetAddress, SourceAddress, NumberOfBytes, Flags, NumberOfBytesTransferred): a page at a time, from
        // physical memory or from addresses, until a page cannot be read, as MmCopyMemory checks and fails on Windows.
        uint64_t mm_copy_memory(api_call& c)
        {
            auto& k = c.kernel;

            constexpr uint32_t copy_physical = 0x1;
            constexpr uint32_t copy_virtual = 0x2;
            constexpr uint64_t page = 0x1000;

            const auto target = c.arg(0);
            const auto source = c.arg(1);
            const auto size = c.arg(2);
            const auto flags = static_cast<uint32_t>(c.arg(3));
            const auto transferred = c.arg(4);

            k.write<uint64_t>(transferred, 0);

            if ((flags != copy_physical && flags != copy_virtual) || (c.cpu.reg(x86_register::cr8) & 0xF) > 1)
            {
                return status(status_invalid_parameter_4);
            }

            if (flags == copy_physical ? !is_physical_range_valid(source, size) : source + size <= source)
            {
                return status(status_conflicting_addresses);
            }

            if (flags == copy_virtual && source <= highest_user_address)
            {
                if (source + size > highest_user_address)
                {
                    return status(status_conflicting_addresses);
                }

                // ZwReadVirtualMemoryEx of the current process.
                const scoped_kernel_access kernel_access{c.win_emu.memory, true};
                std::vector<std::byte> buffer(static_cast<size_t>(std::min<uint64_t>(size, page)));
                uint64_t done = 0;

                while (done < size)
                {
                    const auto chunk = static_cast<size_t>(
                        std::min<uint64_t>(size - done, page - ((source + done) & (page - 1)))
                    );

                    if (!k.translate(k.current_directory(), source + done)
                        || !c.win_emu.memory.try_read_memory(source + done, buffer.data(), chunk))
                    {
                        k.write<uint64_t>(transferred, done);
                        return status(status_partial_copy);
                    }

                    c.win_emu.memory.write_memory(target + done, buffer.data(), chunk);
                    done += chunk;
                }

                k.write<uint64_t>(transferred, done);

                return status(status_success);
            }

            if (flags == copy_virtual && source < system_range_start)
            {
                return status(status_conflicting_addresses);
            }

            if ((((source & (page - 1)) + size + page - 1) >> 12) >= (1ULL << 32))
            {
                return status(status_invalid_parameter_3);
            }

            const scoped_kernel_access kernel_access{c.win_emu.memory, true};
            std::array<std::byte, page> buffer{};
            uint64_t done = 0;
            auto result = status(status_success);

            while (done < size)
            {
                const auto address = source + done;
                const auto chunk = static_cast<size_t>(std::min<uint64_t>(size - done, page - (address & (page - 1))));

                if (flags == copy_physical)
                {
                    if (!physical_memory::is_ram(address >> 12))
                    {
                        result = status(status_invalid_address);
                        break;
                    }

                    k.read_physical(address, buffer.data(), chunk);
                }
                else if (
                    !k.translate(k.current_directory(), address)
                    || !c.win_emu.memory.try_read_memory(address, buffer.data(), chunk)
                )
                {
                    result = status(status_access_violation);
                    break;
                }

                c.win_emu.memory.write_memory(target + done, buffer.data(), chunk);
                done += chunk;
            }

            k.write<uint64_t>(transferred, done);

            return result;
        }

        // Memory on frames that follow each other between two physical addresses, as DMA without a list of pages needs.
        // The kernel maps it with page table entries of the system, so it starts at a page.
        uint64_t allocate_contiguous(
            api_call& c,
            const uint64_t size,
            const uint64_t lowest,
            const uint64_t highest,
            const uint64_t boundary
        )
        {
            auto& k = c.kernel;
            constexpr uint64_t page = 0x1000;

            const auto length = (size + page - 1) & ~(page - 1);

            if (!length || length > 0x10000000)
            {
                return 0;
            }

            const auto base = k.reserve_image_range(static_cast<size_t>(length));

            if (!k.kernel_memory().allocate_memory(base, static_cast<size_t>(length), memory_permission::read_write))
            {
                return 0;
            }

            if (!k.assign_contiguous_frames(base, length / page, lowest, highest, boundary))
            {
                k.kernel_memory().release_memory(base, static_cast<size_t>(length));
                return 0;
            }

            k.contiguous_blocks.emplace(base, length);

            return base;
        }

        // (NumberOfBytes, HighestAcceptableAddress)
        uint64_t mm_allocate_contiguous_memory(api_call& c)
        {
            return allocate_contiguous(c, c.arg(0), 0, c.arg(1), 0);
        }

        // (NumberOfBytes, LowestAcceptableAddress, HighestAcceptableAddress, BoundaryAddressMultiple, ...)
        uint64_t mm_allocate_contiguous_memory_specify_cache(api_call& c)
        {
            return allocate_contiguous(c, c.arg(0), c.arg(1), c.arg(2), c.arg(3));
        }

        uint64_t mm_allocate_non_cached_memory(api_call& c)
        {
            return allocate_contiguous(c, c.arg(0), 0, ~0ULL, 0);
        }

        uint64_t mm_free_contiguous_memory(api_call& c)
        {
            auto& k = c.kernel;
            const auto block = k.contiguous_blocks.find(c.arg(0));

            if (block == k.contiguous_blocks.end())
            {
                k.free(c.arg(0));
                return 0;
            }

            k.release_frames(block->first, block->second);
            k.kernel_memory().release_memory(block->first, static_cast<size_t>(block->second));
            k.contiguous_blocks.erase(block);

            return 0;
        }

        // What the kernel's own export lookup does: find a routine by name in the export directory of an image that is
        // mapped in kernel space. A driver uses it on the kernel's image, or on another driver's, where
        // MmGetSystemRoutineAddress only answers for the kernel and HAL.
        uint64_t rtl_find_exported_routine_by_name(api_call& c)
        {
            auto& k = c.kernel;
            const auto image_base = c.arg(0);
            const auto name_address = c.arg(1);

            if (!image_base || !name_address)
            {
                return 0;
            }

            const auto read_ansi = [&k](const uint64_t address) {
                std::string text{};

                for (size_t i = 0; i < 512; ++i)
                {
                    const auto character = k.read<char>(address + i);

                    if (character == 0)
                    {
                        break;
                    }

                    text.push_back(character);
                }

                return text;
            };

            const auto wanted = read_ansi(name_address);

            if (wanted.empty() || k.read<uint16_t>(image_base) != 0x5A4D)
            {
                return 0;
            }

            const auto nt_headers = image_base + k.read<uint32_t>(image_base + 0x3C);
            constexpr uint32_t pe_signature = 0x00004550;

            if (k.read<uint32_t>(nt_headers) != pe_signature)
            {
                return 0;
            }

            const auto optional_header = nt_headers + 24;
            constexpr uint16_t pe32_plus = 0x20B;

            const auto directories = optional_header + (k.read<uint16_t>(optional_header) == pe32_plus ? 112 : 96);
            const auto export_rva = k.read<uint32_t>(directories);
            const auto export_size = k.read<uint32_t>(directories + 4);

            if (!export_rva)
            {
                return 0;
            }

            const auto directory = image_base + export_rva;
            const auto count = k.read<uint32_t>(directory + 24);
            const auto functions = image_base + k.read<uint32_t>(directory + 28);
            const auto names = image_base + k.read<uint32_t>(directory + 32);
            const auto ordinals = image_base + k.read<uint32_t>(directory + 36);

            for (uint32_t index = 0; index < count; ++index)
            {
                if (read_ansi(image_base + k.read<uint32_t>(names + 4ULL * index)) != wanted)
                {
                    continue;
                }

                const auto ordinal = k.read<uint16_t>(ordinals + 2ULL * index);
                const auto function_rva = k.read<uint32_t>(functions + 4ULL * ordinal);

                // A forwarder points back into the export directory and names another image's routine, which this
                // lookup does not follow, as the kernel's does not either.
                if (function_rva >= export_rva && function_rva < export_rva + export_size)
                {
                    return 0;
                }

                return image_base + function_rva;
            }

            return 0;
        }

        // win32kbase.sys. A driver that watches the keyboard asks the window manager for a key's state; on this
        // machine nobody is at the keyboard, so no key is down and none was pressed since the last call.
        uint64_t nt_user_get_async_key_state(api_call&)
        {
            return 0;
        }

        uint64_t mm_get_system_routine_address(api_call& c)
        {
            auto& k = c.kernel;
            const auto name = u16_to_u8(k.read_unicode_string(c.arg(0)));
            const auto address = export_address(c, name);

            k.log().info("MmGetSystemRoutineAddress(%s) = 0x%" PRIx64 "\n", name.c_str(), address);

            return address;
        }

        // The kernel's RtlPcToFileHeader knows the images of the kernel, where ntdll's knows those of the process.
        uint64_t rtl_pc_to_file_header(api_call& c)
        {
            const auto address = c.arg(0);
            const auto* mod = address >= system_range_start ? c.win_emu.mod_manager.find_by_address(address) : nullptr;
            const auto base = mod ? mod->image_base : 0;

            if (c.arg(1))
            {
                c.kernel.write<uint64_t>(c.arg(1), base);
            }

            return base;
        }

        uint64_t mm_page_entire_driver(api_call& c)
        {
            const auto* mod = c.win_emu.mod_manager.find_by_address(c.arg(0));
            return mod ? mod->image_base : 0;
        }

        uint64_t mm_lock_pagable_data_section(api_call& c)
        {
            return c.arg(0);
        }

        // StartIo drivers: the emulated I/O manager never queues packets, so a started IRP goes to StartIo directly, at
        // DISPATCH_LEVEL as the kernel calls it.
        uint64_t io_start_packet(api_call& c)
        {
            auto& k = c.kernel;
            const auto device = c.arg(0);
            const auto irp = c.arg(1);
            const auto driver_object = k.read<uint64_t>(device + device_object_layout::driver_object);
            const auto start_io = k.read<uint64_t>(driver_object + driver_object_layout::driver_start_io);

            if (!start_io)
            {
                return 0;
            }

            constexpr uint64_t dispatch_level = 2;

            k.write<uint64_t>(device + device_object_layout::current_irp, irp);
            call_at_level(c, start_io, {device, irp}, dispatch_level);

            return 0;
        }

        uint64_t io_start_next_packet(api_call& c)
        {
            c.kernel.write<uint64_t>(c.arg(0) + device_object_layout::current_irp, 0);
            return 0;
        }

        // Cancel-safe queues (IO_CSQ). The queue is the driver's: it keeps the requests and has a lock, and the kernel
        // reaches both through the six routines the driver gave. What the kernel adds is that a request in the queue
        // can be cancelled at any time without the driver seeing a request twice: while it is queued it has the
        // kernel's cancel routine, and whoever takes that routine out of the request - the cancel routine itself, or
        // the routine that hands the request back to the driver - is the one that has the request.
        constexpr uint32_t io_type_csq_irp_context = 1;
        constexpr uint32_t io_type_csq = 2;
        constexpr uint32_t io_type_csq_ex = 3;

        constexpr uint64_t csq_insert_irp = 0x8;
        constexpr uint64_t csq_remove_irp = 0x10;
        constexpr uint64_t csq_peek_next_irp = 0x18;
        constexpr uint64_t csq_acquire_lock = 0x20;
        constexpr uint64_t csq_release_lock = 0x28;
        constexpr uint64_t csq_complete_canceled_irp = 0x30;
        constexpr uint64_t csq_reserve_pointer = 0x38;

        // IO_CSQ_IRP_CONTEXT, by which a driver finds one request again: its type, the request and the queue.
        constexpr uint64_t csq_context_irp = 0x8;
        constexpr uint64_t csq_context_csq = 0x10;

        // What a queued request keeps in DriverContext: its context if it has one, else its queue.
        constexpr uint64_t irp_csq_context = irp_layout::driver_context + 0x18;
        constexpr std::string_view csq_cancel_routine = "IopCsqCancelRoutine";

        uint64_t initialize_csq(api_call& c, const uint32_t type)
        {
            const auto csq = c.arg(0);
            c.kernel.write<uint32_t>(csq, type);

            for (size_t i = 0; i < 6; ++i)
            {
                c.kernel.write<uint64_t>(csq + 8 + i * 8, c.arg(1 + i));
            }

            c.kernel.write<uint64_t>(csq + csq_reserve_pointer, 0);

            return status(status_success);
        }

        uint64_t io_csq_initialize(api_call& c)
        {
            return initialize_csq(c, io_type_csq);
        }

        uint64_t io_csq_initialize_ex(api_call& c)
        {
            return initialize_csq(c, io_type_csq_ex);
        }

        // One call of a routine about a queue: the queue, where its routines return to, and the KIRQL its lock
        // routines keep the level in, which the kernel's routine has on its stack.
        struct csq_run
        {
            driver_manager::impl* kernel{};
            uint64_t csq{};
            uint64_t resume{};
            uint64_t level{};

            void call(
                vcpu_context& vcpu,
                const uint64_t routine,
                const std::vector<uint64_t>& arguments,
                impl::return_handler next
            ) const
            {
                this->kernel->call(
                    vcpu,
                    this->kernel->read<uint64_t>(this->csq + routine),
                    arguments,
                    this->resume,
                    std::move(next),
                    true
                );
            }

            void acquire(vcpu_context& vcpu, impl::return_handler next) const
            {
                this->kernel->write<uint64_t>(this->csq + csq_reserve_pointer, 0);
                this->call(vcpu, csq_acquire_lock, {this->csq, this->level}, std::move(next));
            }

            // Lets go of the queue's lock and returns to the caller of the kernel's routine.
            void release_and_return(vcpu_context& vcpu, const uint64_t result) const
            {
                this->release(vcpu, [run = *this, result](vcpu_context& current, uint64_t) {
                    run.finish(current, result);
                });
            }

            void release(vcpu_context& vcpu, impl::return_handler next) const
            {
                this->call(
                    vcpu, csq_release_lock, {this->csq, this->kernel->read<uint8_t>(this->level)}, std::move(next)
                );
            }

            void finish(vcpu_context& vcpu, const uint64_t result) const
            {
                this->kernel->free(this->level);
                vcpu.x64_cpu().reg(x86_register::rax, result);
            }
        };

        csq_run begin_csq(api_call& c, const uint64_t csq)
        {
            const auto level = c.kernel.allocate(8);
            c.kernel.write<uint64_t>(level, 0);
            c.deferred = true;

            return csq_run{.kernel = &c.kernel, .csq = csq, .resume = c.return_address(), .level = level};
        }

        // The request leaves the queue for good: its context, if it has one, names it no longer.
        void forget_csq_context(driver_manager::impl& k, const uint64_t irp)
        {
            const auto context = k.read<uint64_t>(irp + irp_csq_context);

            if (context && k.read<uint32_t>(context) == io_type_csq_irp_context)
            {
                k.write<uint64_t>(context + csq_context_irp, 0);
            }

            k.write<uint64_t>(irp + irp_csq_context, 0);
        }

        // IoCsqInsertIrp(Csq, Irp, Context) and IoCsqInsertIrpEx(Csq, Irp, Context, InsertContext): with the queue's
        // lock held the driver puts the request in its queue, and the request is marked pending and given the kernel's
        // cancel routine. A queue of the extended kind may refuse the request, which then is neither. A request that
        // was cancelled before it came is taken out again and handed to the driver as a cancelled one.
        uint64_t csq_insert(api_call& c, const uint64_t insert_context)
        {
            auto& k = c.kernel;
            const auto irp = c.arg(1);
            const auto context = c.arg(2);
            const auto run = begin_csq(c, c.arg(0));
            const auto extended = k.read<uint32_t>(run.csq) == io_type_csq_ex;

            if (context)
            {
                k.write<uint64_t>(irp + irp_csq_context, context);
                k.write<uint64_t>(context + csq_context_irp, irp);
                k.write<uint64_t>(context + csq_context_csq, run.csq);
                k.write<uint32_t>(context, io_type_csq_irp_context);
            }
            else
            {
                k.write<uint64_t>(irp + irp_csq_context, run.csq);
            }

            const auto inserted = [&k, run, irp, extended](vcpu_context& vcpu, const uint64_t answer) {
                const auto result = extended ? answer : 0;

                if (extended && static_cast<int32_t>(answer) < 0)
                {
                    run.release_and_return(vcpu, result);
                    return;
                }

                const auto stack = k.read<uint64_t>(irp + irp_layout::current_stack_location);
                const auto control = k.read<uint8_t>(stack + io_stack_location_layout::control);

                k.write<uint8_t>(stack + io_stack_location_layout::control, static_cast<uint8_t>(control | 0x01));

                if (k.read<uint8_t>(irp + irp_layout::cancel) == 0)
                {
                    k.write<uint64_t>(irp + irp_layout::cancel_routine, k.internal_routine(csq_cancel_routine));
                    run.release_and_return(vcpu, result);

                    return;
                }

                run.call(vcpu, csq_remove_irp, {run.csq, irp}, [&k, run, irp, result](vcpu_context& removed, uint64_t) {
                    forget_csq_context(k, irp);

                    run.release(removed, [run, irp, result](vcpu_context& released, uint64_t) {
                        run.call(
                            released,
                            csq_complete_canceled_irp,
                            {run.csq, irp},
                            [run, result](vcpu_context& completed, uint64_t) { run.finish(completed, result); }
                        );
                    });
                });
            };

            run.acquire(c.vcpu, [run, irp, extended, insert_context, inserted](vcpu_context& vcpu, uint64_t) {
                run.call(
                    vcpu,
                    csq_insert_irp,
                    extended ? std::vector{run.csq, irp, insert_context} : std::vector{run.csq, irp},
                    inserted
                );
            });

            return 0;
        }

        uint64_t io_csq_insert_irp(api_call& c)
        {
            return csq_insert(c, 0);
        }

        uint64_t io_csq_insert_irp_ex(api_call& c)
        {
            return csq_insert(c, c.arg(3));
        }

        // Takes the request out of the queue and gives it back to the driver, with the lock held: nothing in it says
        // that it is queued any more.
        void take_from_csq(const csq_run& run, vcpu_context& vcpu, const uint64_t irp)
        {
            run.call(vcpu, csq_remove_irp, {run.csq, irp}, [run, irp](vcpu_context& removed, uint64_t) {
                forget_csq_context(*run.kernel, irp);
                run.release_and_return(removed, irp);
            });
        }

        // IoCsqRemoveIrp(Csq, Context): the request the context names, unless there is none or it is being cancelled.
        uint64_t io_csq_remove_irp(api_call& c)
        {
            const auto context = c.arg(1);
            const auto run = begin_csq(c, c.arg(0));

            run.acquire(c.vcpu, [run, context](vcpu_context& vcpu, uint64_t) {
                auto& k = *run.kernel;
                const auto irp = k.read<uint64_t>(context + csq_context_irp);

                if (!irp || k.read<uint64_t>(irp + irp_layout::cancel_routine) == 0)
                {
                    run.release_and_return(vcpu, 0);
                    return;
                }

                k.write<uint64_t>(irp + irp_layout::cancel_routine, 0);
                take_from_csq(run, vcpu, irp);
            });

            return 0;
        }

        // The next request of the queue after `previous` that is not being cancelled, for IoCsqRemoveNextIrp.
        void take_next_from_csq(
            const csq_run& run,
            vcpu_context& vcpu,
            const uint64_t previous,
            const uint64_t peek_context
        )
        {
            run.call(
                vcpu,
                csq_peek_next_irp,
                {run.csq, previous, peek_context},
                [run, peek_context](vcpu_context& peeked, const uint64_t irp) {
                    auto& k = *run.kernel;

                    if (!irp)
                    {
                        run.release_and_return(peeked, 0);
                        return;
                    }

                    if (k.read<uint64_t>(irp + irp_layout::cancel_routine) == 0)
                    {
                        take_next_from_csq(run, peeked, irp, peek_context);
                        return;
                    }

                    k.write<uint64_t>(irp + irp_layout::cancel_routine, 0);
                    take_from_csq(run, peeked, irp);
                }
            );
        }

        // IoCsqRemoveNextIrp(Csq, PeekContext): the first request the driver's routine picks.
        uint64_t io_csq_remove_next_irp(api_call& c)
        {
            const auto peek_context = c.arg(1);
            const auto run = begin_csq(c, c.arg(0));

            run.acquire(c.vcpu, [run, peek_context](vcpu_context& vcpu, uint64_t) {
                take_next_from_csq(run, vcpu, 0, peek_context);
            });

            return 0;
        }

        // IopCsqCancelRoutine(DeviceObject, Irp), the cancel routine of a queued request: it lets go of the cancel spin
        // lock, has the driver take the request out of its queue under the queue's lock, and hands it to the driver's
        // routine for cancelled requests, which completes it.
        uint64_t iop_csq_cancel_routine(api_call& c)
        {
            auto& k = c.kernel;
            const auto irp = c.arg(1);

            c.cpu.reg(x86_register::cr8, k.read<uint8_t>(irp + irp_layout::cancel_irql) & 0xF);

            const auto context = k.read<uint64_t>(irp + irp_csq_context);
            const auto type = context ? k.read<uint32_t>(context) : 0;

            if (type != io_type_csq_irp_context && type != io_type_csq && type != io_type_csq_ex)
            {
                return 0;
            }

            const auto run = begin_csq(
                c, type == io_type_csq_irp_context ? k.read<uint64_t>(context + csq_context_csq) : context
            );

            run.acquire(c.vcpu, [run, irp, context](vcpu_context& vcpu, uint64_t) {
                run.call(vcpu, csq_remove_irp, {run.csq, irp}, [run, irp, context](vcpu_context& removed, uint64_t) {
                    // A request without a context of its own goes on naming its queue.
                    if (context != run.csq)
                    {
                        forget_csq_context(*run.kernel, irp);
                    }

                    run.release(removed, [run, irp](vcpu_context& released, uint64_t) {
                        run.call(
                            released,
                            csq_complete_canceled_irp,
                            {run.csq, irp},
                            [run](vcpu_context& completed, uint64_t) { run.finish(completed, 0); }
                        );
                    });
                });
            });

            return 0;
        }

        // IoAcquireCancelSpinLock and IoReleaseCancelSpinLock: the lock is held at DISPATCH_LEVEL, and letting go of
        // it brings back the level its holder names.
        uint64_t io_acquire_cancel_spin_lock(api_call& c)
        {
            const auto level = static_cast<uint8_t>(c.cpu.reg(x86_register::cr8) & 0xF);

            c.cpu.reg(x86_register::cr8, 2);
            write_out<uint8_t>(c, c.arg(0), level);

            return 0;
        }

        uint64_t io_release_cancel_spin_lock(api_call& c)
        {
            c.cpu.reg(x86_register::cr8, c.arg(0) & 0xF);
            return 0;
        }

        uint64_t io_cancel_irp(api_call& c)
        {
            const auto returned = [](vcpu_context& vcpu, uint64_t) {
                vcpu.x64_cpu().reg(x86_register::rax, 1);
            };

            if (!c.kernel.cancel_irp(c.vcpu, c.arg(0), c.return_address(), returned, true))
            {
                return 0;
            }

            c.deferred = true;

            return 1;
        }

        uint64_t io_get_requestor_session_id(api_call& c)
        {
            write_out<uint32_t>(c, c.arg(1), 1);
            return status(status_success);
        }

        uint64_t rtl_register_feature_configuration_change_notification(api_call& c)
        {
            write_out<uint64_t>(c, c.arg(2), 0);
            write_out<uint64_t>(c, c.arg(3), c.kernel.next_cookie++);

            return status(status_success);
        }

        uint64_t return_not_found(api_call&)
        {
            return status(status_not_found);
        }

        // (PhysicalAddress, NumberOfBytes, CacheType or Protect): a window onto physical memory, in system addresses.
        uint64_t mm_map_io_space(api_call& c)
        {
            return c.kernel.map_io_space(c.arg(0), c.arg(1));
        }

        uint64_t mm_unmap_io_space(api_call& c)
        {
            c.kernel.unmap_io_space(c.arg(0));
            return 0;
        }

        constexpr uint64_t work_item_size = 0x40;

        uint64_t io_allocate_work_item(api_call& c)
        {
            const auto item = c.kernel.allocate(work_item_size);
            c.kernel.write<uint64_t>(item, c.arg(0));

            return item;
        }

        // (IoObject, IoWorkItem): the work item is memory of the driver, of the size IoSizeofWorkItem gives.
        uint64_t io_initialize_work_item(api_call& c)
        {
            const std::vector<std::byte> zeros(work_item_size);
            c.win_emu.memory.write_memory(c.arg(1), zeros.data(), zeros.size());
            c.kernel.write<uint64_t>(c.arg(1), c.arg(0));

            return 0;
        }

        uint64_t io_sizeof_work_item(api_call&)
        {
            return work_item_size;
        }

        // IoCreateFile and its relatives are NtCreateFile with more to say about how the I/O manager goes about it:
        // the eleven arguments they share are the same.
        uint64_t io_create_file(api_call& c)
        {
            std::vector<uint64_t> arguments(11);

            for (size_t i = 0; i < arguments.size(); ++i)
            {
                arguments[i] = c.arg(i);
            }

            return call_and_return(c, c.kernel.find_ntdll_export("NtCreateFile"), arguments);
        }

        // Rundown protection (EX_RUNDOWN_REF): a count of those inside, two for each, and the lowest bit once somebody
        // waits for them to leave, after which nobody gets in.
        constexpr uint64_t rundown_active = 1;
        constexpr uint64_t rundown_count = 2;

        uint64_t initialize_rundown(api_call& c)
        {
            c.kernel.write<uint64_t>(c.arg(0), 0);
            return 0;
        }

        uint64_t complete_rundown(api_call& c)
        {
            c.kernel.write<uint64_t>(c.arg(0), rundown_active);
            return 0;
        }

        uint64_t acquire_rundown(api_call& c, const uint64_t reference, const uint64_t count)
        {
            const auto value = c.kernel.read<uint64_t>(reference);

            if ((value & rundown_active) != 0)
            {
                return 0;
            }

            c.kernel.write<uint64_t>(reference, value + count * rundown_count);

            return 1;
        }

        uint64_t release_rundown(api_call& c, const uint64_t reference, const uint64_t count)
        {
            const auto value = c.kernel.read<uint64_t>(reference);
            const auto held = value & ~rundown_active;

            c.kernel.write<uint64_t>(
                reference, (held - std::min(held, count * rundown_count)) | (value & rundown_active)
            );

            return 0;
        }

        uint64_t wait_for_rundown(api_call& c, const uint64_t reference)
        {
            const auto value = c.kernel.read<uint64_t>(reference);
            c.kernel.write<uint64_t>(reference, value | rundown_active);
            c.retry = (value & ~rundown_active) != 0;

            c.wait_condition = [&k = c.kernel, reference] {
                return (k.read<uint64_t>(reference) & ~rundown_active) == 0;
            };

            return 0;
        }

        uint64_t ex_acquire_rundown_protection(api_call& c)
        {
            return acquire_rundown(c, c.arg(0), 1);
        }

        uint64_t ex_acquire_rundown_protection_ex(api_call& c)
        {
            return acquire_rundown(c, c.arg(0), c.arg(1));
        }

        uint64_t ex_release_rundown_protection(api_call& c)
        {
            return release_rundown(c, c.arg(0), 1);
        }

        uint64_t ex_release_rundown_protection_ex(api_call& c)
        {
            return release_rundown(c, c.arg(0), c.arg(1));
        }

        uint64_t ex_wait_for_rundown_protection_release(api_call& c)
        {
            return wait_for_rundown(c, c.arg(0));
        }

        // EX_RUNDOWN_REF_CACHE_AWARE keeps a count for each processor, so that they do not share a cache line. The
        // emulated processors take turns, and one count does for all of them.
        struct cache_aware_rundown_layout
        {
            static constexpr uint64_t references = 0x0;
            static constexpr uint64_t pool_to_free = 0x8;
            static constexpr uint64_t reference_size = 0x10;
            static constexpr uint64_t number = 0x14;
            static constexpr uint64_t size = 0x18;
            static constexpr uint64_t count_offset = 0x40;
        };

        void initialize_cache_aware_rundown(api_call& c, const uint64_t rundown)
        {
            auto& k = c.kernel;

            k.write<uint64_t>(
                rundown + cache_aware_rundown_layout::references, rundown + cache_aware_rundown_layout::count_offset
            );

            k.write<uint64_t>(rundown + cache_aware_rundown_layout::pool_to_free, rundown);
            k.write<uint32_t>(rundown + cache_aware_rundown_layout::reference_size, 0x40);
            k.write<uint32_t>(rundown + cache_aware_rundown_layout::number, 1);
            k.write<uint64_t>(rundown + cache_aware_rundown_layout::count_offset, 0);
        }

        uint64_t cache_aware_count(api_call& c)
        {
            return c.kernel.read<uint64_t>(c.arg(0) + cache_aware_rundown_layout::references);
        }

        uint64_t ex_allocate_cache_aware_rundown_protection(api_call& c)
        {
            const auto rundown = c.kernel.allocate(cache_aware_rundown_layout::count_offset + 0x40);
            initialize_cache_aware_rundown(c, rundown);

            return rundown;
        }

        uint64_t ex_size_of_rundown_protection_cache_aware(api_call&)
        {
            return cache_aware_rundown_layout::count_offset + 0x40;
        }

        uint64_t ex_initialize_rundown_protection_cache_aware(api_call& c)
        {
            initialize_cache_aware_rundown(c, c.arg(0));
            return 0;
        }

        uint64_t ex_reinitialize_rundown_protection_cache_aware(api_call& c)
        {
            c.kernel.write<uint64_t>(cache_aware_count(c), 0);
            return 0;
        }

        uint64_t ex_rundown_completed_cache_aware(api_call& c)
        {
            c.kernel.write<uint64_t>(cache_aware_count(c), rundown_active);
            return 0;
        }

        uint64_t ex_acquire_rundown_protection_cache_aware(api_call& c)
        {
            return acquire_rundown(c, cache_aware_count(c), 1);
        }

        uint64_t ex_acquire_rundown_protection_cache_aware_ex(api_call& c)
        {
            return acquire_rundown(c, cache_aware_count(c), c.arg(1));
        }

        uint64_t ex_release_rundown_protection_cache_aware(api_call& c)
        {
            return release_rundown(c, cache_aware_count(c), 1);
        }

        uint64_t ex_release_rundown_protection_cache_aware_ex(api_call& c)
        {
            return release_rundown(c, cache_aware_count(c), c.arg(1));
        }

        uint64_t ex_wait_for_rundown_protection_release_cache_aware(api_call& c)
        {
            return wait_for_rundown(c, cache_aware_count(c));
        }

        uint64_t write_zero_pointer(api_call& c)
        {
            c.kernel.write<uint64_t>(c.arg(0), 0);
            return 0;
        }

        // (Thread, Priority): the base priority the thread had, which is the one of a normal thread.
        // KeSetActualBasePriorityThread(Thread, Priority): the base priority it had.
        uint64_t ke_set_actual_base_priority_thread(api_call& c)
        {
            auto& k = c.kernel;
            const auto previous = k.read<int8_t>(c.arg(0) + ethread_layout::base_priority);
            const auto priority = static_cast<int8_t>(std::clamp<int64_t>(static_cast<int32_t>(c.arg(1)), 1, 31));

            k.write<int8_t>(c.arg(0) + ethread_layout::base_priority, priority);
            k.write<int8_t>(c.arg(0) + ethread_layout::priority, priority);

            return static_cast<uint64_t>(static_cast<int64_t>(previous));
        }

        // KeSetBasePriorityThread(Thread, Increment): the thread's base priority becomes its process's and the
        // increment, between 1 and 15 for a process that is not real-time, and an increment of 16 or more either way
        // goes to the end of that range. It returns the increment the thread had.
        uint64_t ke_set_base_priority_thread(api_call& c)
        {
            auto& k = c.kernel;
            constexpr int32_t saturation = 16;

            const auto thread = c.arg(0);
            const auto increment = static_cast<int32_t>(c.arg(1));
            const auto process = k.read<uint64_t>(thread + ethread_layout::process);

            const auto priority_at = [&k](const uint64_t address) {
                return static_cast<int32_t>(k.read<int8_t>(address));
            };

            const auto process_base = process ? priority_at(process + eprocess_layout::base_priority)
                                              : static_cast<int32_t>(normal_base_priority);

            const auto previous = priority_at(thread + ethread_layout::base_priority) - process_base;

            const auto real_time = process_base >= saturation;
            const auto lowest = real_time ? saturation : 1;
            const auto highest = real_time ? 31 : saturation - 1;
            auto base = process_base + increment;

            if (increment >= saturation)
            {
                base = highest;
            }
            else if (increment <= -saturation)
            {
                base = lowest;
            }

            const auto priority = static_cast<int8_t>(std::clamp(base, lowest, highest));
            k.write<int8_t>(thread + ethread_layout::base_priority, priority);
            k.write<int8_t>(thread + ethread_layout::priority, priority);

            return static_cast<uint64_t>(static_cast<int64_t>(previous));
        }

        // KeSetPriorityThread(Thread, Priority): the priority it had.
        uint64_t ke_set_priority_thread(api_call& c)
        {
            const auto previous = c.kernel.read<int8_t>(c.arg(0) + ethread_layout::priority);

            c.kernel.write<int8_t>(
                c.arg(0) + ethread_layout::priority,
                static_cast<int8_t>(std::clamp<int64_t>(static_cast<int32_t>(c.arg(1)), 0, 31))
            );

            return static_cast<uint64_t>(static_cast<int64_t>(previous));
        }

        uint64_t ke_query_priority_thread(api_call& c)
        {
            return static_cast<uint64_t>(
                static_cast<int64_t>(c.kernel.read<int8_t>(c.arg(0) + ethread_layout::priority))
            );
        }

        // SeRegisterImageVerificationCallback(ImageType, CallbackType, CallbackFunction, CallbackContext, Token,
        // CallbackHandle): the checks Windows makes, and a registration with the callback object of the kind. Drivers
        // get the informational callbacks (type 0), and image type 4 the ones that can refuse an image (type 1). No
        // image is verified here, so the routine is never called.
        uint64_t se_register_image_verification_callback(api_call& c)
        {
            constexpr uint32_t image_type_driver = 1;
            constexpr uint32_t image_type_refusable = 4;

            const auto image_type = static_cast<uint32_t>(c.arg(0));
            const auto callback_type = static_cast<uint32_t>(c.arg(1));

            if (image_type != image_type_driver && image_type != image_type_refusable)
            {
                return status(status_invalid_parameter_1);
            }

            if (callback_type != (image_type == image_type_driver ? 0U : 1U))
            {
                return status(status_invalid_parameter_2);
            }

            if (c.arg(4))
            {
                return status(status_invalid_parameter_5);
            }

            c.kernel.write<uint64_t>(c.arg(5), c.kernel.allocate(0x20));

            return status(status_success);
        }

        uint64_t io_queue_work_item(api_call& c)
        {
            queue_call(c, c.arg(1), {c.kernel.read<uint64_t>(c.arg(0)), c.arg(3)});
            return 0;
        }

        uint64_t io_queue_work_item_ex(api_call& c)
        {
            queue_call(c, c.arg(1), {c.kernel.read<uint64_t>(c.arg(0)), c.arg(3), c.arg(0)});
            return 0;
        }

        uint64_t ex_queue_work_item(api_call& c)
        {
            const auto item = c.arg(0);

            queue_call(
                c,
                c.kernel.read<uint64_t>(item + work_queue_item_layout::worker_routine),
                {c.kernel.read<uint64_t>(item + work_queue_item_layout::parameter)}
            );

            return 0;
        }

        uint64_t ke_initialize_dpc(api_call& c)
        {
            const auto dpc = c.arg(0);
            c.kernel.write<uint8_t>(dpc, 0x13); // DpcObject
            c.kernel.write<uint64_t>(dpc + kdpc_layout::deferred_routine, c.arg(1));
            c.kernel.write<uint64_t>(dpc + kdpc_layout::deferred_context, c.arg(2));

            return 0;
        }

        void queue_dpc(driver_manager::impl& k, const uint64_t dpc, const uint64_t argument1, const uint64_t argument2)
        {
            k.write<uint64_t>(dpc + kdpc_layout::system_argument1, argument1);
            k.write<uint64_t>(dpc + kdpc_layout::system_argument2, argument2);

            queue_call(
                k,
                k.read<uint64_t>(dpc + kdpc_layout::deferred_routine),
                {dpc, k.read<uint64_t>(dpc + kdpc_layout::deferred_context), argument1, argument2}
            );
        }

        uint64_t ke_insert_queue_dpc(api_call& c)
        {
            queue_dpc(c.kernel, c.arg(0), c.arg(1), c.arg(2));
            return 1;
        }

        uint64_t ke_initialize_timer(api_call& c)
        {
            const std::array<std::byte, 0x40> zeros{};
            c.win_emu.memory.write_memory(c.arg(0), zeros.data(), zeros.size());
            c.kernel.write<uint8_t>(c.arg(0) + dispatcher_header_layout::type, 8);

            return 0;
        }

        uint64_t ke_initialize_timer_ex(api_call& c)
        {
            ke_initialize_timer(c);

            c.kernel.write<uint8_t>(
                c.arg(0) + dispatcher_header_layout::type, static_cast<uint8_t>(8 + (c.arg(1) & 1))
            );

            return 0;
        }

        // A timer is due after the relative time of a negative due time, or at the system time of a positive one. Until
        // then it is not signaled; fire_due_timers signals it and queues its DPC.
        uint64_t set_timer(
            api_call& c,
            const uint64_t timer,
            const int64_t due_time,
            const uint32_t period_ms,
            const uint64_t dpc
        )
        {
            auto& k = c.kernel;
            const auto now = kuser_qword(c, 0x8);
            auto due = now;

            if (due_time < 0)
            {
                due = now + static_cast<uint64_t>(-due_time);
            }
            else if (const auto system_time = kuser_qword(c, 0x14); static_cast<uint64_t>(due_time) > system_time)
            {
                due = now + (static_cast<uint64_t>(due_time) - system_time);
            }

            const auto was_set = k.timers.contains(timer);

            k.write<int32_t>(timer + dispatcher_header_layout::signal_state, 0);

            k.timers.insert_or_assign(
                timer, driver_manager::impl::kernel_timer{.due = due, .period = uint64_t{period_ms} * 10000, .dpc = dpc}
            );

            return was_set ? 1 : 0;
        }

        uint64_t ke_set_timer(api_call& c)
        {
            return set_timer(c, c.arg(0), static_cast<int64_t>(c.arg(1)), 0, c.arg(2));
        }

        uint64_t ke_set_timer_ex(api_call& c)
        {
            return set_timer(c, c.arg(0), static_cast<int64_t>(c.arg(1)), static_cast<uint32_t>(c.arg(2)), c.arg(3));
        }

        uint64_t ke_set_coalescable_timer(api_call& c)
        {
            return set_timer(c, c.arg(0), static_cast<int64_t>(c.arg(1)), static_cast<uint32_t>(c.arg(2)), c.arg(4));
        }

        uint64_t ke_cancel_timer(api_call& c)
        {
            return c.kernel.timers.erase(c.arg(0)) ? 1 : 0;
        }

        uint64_t ke_read_state(api_call& c)
        {
            return static_cast<uint32_t>(c.kernel.read<int32_t>(c.arg(0) + dispatcher_header_layout::signal_state));
        }

        // PsGetCurrentProcessId: the process the thread is a thread of, whatever process it is attached to.
        uint64_t current_process_id(api_call& c)
        {
            return c.kernel.read<uint64_t>(c.kernel.thread_object(c.thread_id()) + ethread_layout::unique_process);
        }

        uint64_t current_thread_id(api_call& c)
        {
            return c.thread_id();
        }

        // PsGetCurrentProcess: the process the thread runs in, which is the one it is attached to when it is.
        uint64_t current_process(api_call& c)
        {
            return c.kernel.attached_process(c.thread_id());
        }

        // KAPC_STATE: the emulator queues no APCs in these lists, so a state that moves takes empty lists along.
        void move_apc_state(driver_manager::impl& k, const uint64_t from, const uint64_t to)
        {
            k.initialize_list(to);
            k.initialize_list(to + 16);

            k.write<uint64_t>(
                to + ethread_layout::apc_state_process_offset,
                k.read<uint64_t>(from + ethread_layout::apc_state_process_offset)
            );

            for (uint64_t i = 0; i < 3; ++i)
            {
                k.write<uint8_t>(
                    to + ethread_layout::apc_state_pending_offset + i,
                    k.read<uint8_t>(from + ethread_layout::apc_state_pending_offset + i)
                );
            }
        }

        // KiAttachProcess: what the thread was in goes to the saved state, and the thread runs in the process.
        void attach_to_process(api_call& c, const uint64_t process, const uint64_t saved)
        {
            auto& k = c.kernel;
            const auto thread = k.thread_object(c.thread_id());
            const auto state = thread + ethread_layout::apc_list_head;

            move_apc_state(k, state, saved);

            k.initialize_list(state);
            k.initialize_list(state + 16);
            k.write<uint16_t>(thread + ethread_layout::apc_state_pending, 0);
            k.write<uint8_t>(thread + ethread_layout::apc_state_pending + 2, 0);

            if (saved == thread + ethread_layout::saved_apc_state)
            {
                k.write<uint8_t>(thread + ethread_layout::apc_state_index, 1);
            }

            k.write<uint64_t>(thread + ethread_layout::apc_state_process, process);
            k.apply_directory(c.vcpu);
        }

        void detach_from_process(api_call& c, const uint64_t saved)
        {
            auto& k = c.kernel;
            const auto thread = k.thread_object(c.thread_id());

            move_apc_state(k, saved, thread + ethread_layout::apc_list_head);

            if (saved == thread + ethread_layout::saved_apc_state)
            {
                k.write<uint64_t>(saved + ethread_layout::apc_state_process_offset, 0);
                k.write<uint8_t>(thread + ethread_layout::apc_state_index, 0);
            }

            k.apply_directory(c.vcpu);
        }

        // KeStackAttachProcess(Process, ApcState). The caller's state says how to come back: 1 as its process when
        // the thread was in the process already, none when what it left is kept in the thread, and else what it
        // left - a thread that was attached already has nowhere else to keep that.
        uint64_t ke_stack_attach_process(api_call& c)
        {
            auto& k = c.kernel;
            const auto thread = k.thread_object(c.thread_id());
            const auto state_process = c.arg(1) + ethread_layout::apc_state_process_offset;

            if (k.read<uint64_t>(thread + ethread_layout::apc_state_process) == c.arg(0))
            {
                k.write<uint64_t>(state_process, 1);
            }
            else if (k.read<uint8_t>(thread + ethread_layout::apc_state_index) != 0)
            {
                attach_to_process(c, c.arg(0), c.arg(1));
            }
            else
            {
                attach_to_process(c, c.arg(0), thread + ethread_layout::saved_apc_state);
                k.write<uint64_t>(state_process, 0);
            }

            return 0;
        }

        uint64_t ke_unstack_detach_process(api_call& c)
        {
            auto& k = c.kernel;
            const auto left = k.read<uint64_t>(c.arg(0) + ethread_layout::apc_state_process_offset);

            if (left == 0)
            {
                detach_from_process(c, k.thread_object(c.thread_id()) + ethread_layout::saved_apc_state);
            }
            else if (left != 1)
            {
                detach_from_process(c, c.arg(0));
            }

            return 0;
        }

        uint64_t ke_attach_process(api_call& c)
        {
            auto& k = c.kernel;
            const auto thread = k.thread_object(c.thread_id());

            if (k.read<uint64_t>(thread + ethread_layout::apc_state_process) != c.arg(0)
                && k.read<uint8_t>(thread + ethread_layout::apc_state_index) == 0)
            {
                attach_to_process(c, c.arg(0), thread + ethread_layout::saved_apc_state);
            }

            return 0;
        }

        uint64_t ke_detach_process(api_call& c)
        {
            auto& k = c.kernel;
            const auto thread = k.thread_object(c.thread_id());

            if (k.read<uint8_t>(thread + ethread_layout::apc_state_index) != 0)
            {
                detach_from_process(c, thread + ethread_layout::saved_apc_state);
            }

            return 0;
        }

        uint64_t ke_is_attached_process(api_call& c)
        {
            return c.kernel.read<uint8_t>(c.kernel.thread_object(c.thread_id()) + ethread_layout::apc_state_index) == 1
                ? 1
                : 0;
        }

        uint64_t current_thread(api_call& c)
        {
            return c.kernel.thread_object(c.thread_id());
        }

        // A field of the process or thread object the routine is given. The kernel's accessors are no more than
        // this, and a driver that reads the field itself finds the same.
        template <uint64_t Offset>
        uint64_t object_field(api_call& c)
        {
            return c.kernel.read<uint64_t>(c.arg(0) + Offset);
        }

        // The same for the thread that runs.
        template <uint64_t Offset>
        uint64_t current_thread_field(api_call& c)
        {
            return c.kernel.read<uint64_t>(c.kernel.thread_object(c.thread_id()) + Offset);
        }

        uint64_t process_image_file_name(api_call& c)
        {
            return c.arg(0) + eprocess_layout::image_file_name;
        }

        uint64_t process_exit_status(api_call& c)
        {
            return c.kernel.read<uint32_t>(c.arg(0) + eprocess_layout::exit_status);
        }

        uint64_t process_exit_called(api_call& c)
        {
            return (c.kernel.read<uint32_t>(c.arg(0) + eprocess_layout::flags) & eprocess_layout::flag_exiting) ? 1 : 0;
        }

        uint64_t is_protected_process(api_call& c)
        {
            return (c.kernel.read<uint8_t>(c.arg(0) + eprocess_layout::protection) & 7) ? 1 : 0;
        }

        uint64_t is_system_process(api_call& c)
        {
            return c.arg(0) == c.kernel.system_process ? 1 : 0;
        }

        uint64_t is_system_thread(api_call& c)
        {
            return (c.kernel.read<uint32_t>(c.arg(0) + ethread_layout::misc_flags)
                    & ethread_layout::misc_flag_system_thread)
                ? 1
                : 0;
        }

        uint64_t is_thread_terminating(api_call& c)
        {
            return (c.kernel.read<uint32_t>(c.arg(0) + ethread_layout::cross_thread_flags)
                    & ethread_layout::cross_flag_terminated)
                ? 1
                : 0;
        }

        // The kernel finds a process or a thread by its id in PspCidTable, and answers STATUS_INVALID_CID for an id
        // that names none or names the other kind.
        uint64_t ps_lookup_process_by_process_id(api_call& c)
        {
            const auto process = c.kernel.object_of_id(c.arg(0), dispatcher_process);

            if (!process)
            {
                return status(status_invalid_cid);
            }

            write_out<uint64_t>(c, c.arg(1), process);

            return status(status_success);
        }

        uint64_t ps_lookup_thread_by_thread_id(api_call& c)
        {
            const auto thread = c.kernel.object_of_id(c.arg(0), dispatcher_thread);

            if (!thread)
            {
                return status(status_invalid_cid);
            }

            write_out<uint64_t>(c, c.arg(1), thread);

            return status(status_success);
        }

        // PsLookupProcessThreadByCid(Cid, Process, Thread): the thread of the id, when it is a thread of the process
        // the client id names, and its process for a caller that asks for it.
        uint64_t ps_lookup_process_thread_by_cid(api_call& c)
        {
            auto& k = c.kernel;
            const auto thread = k.object_of_id(k.read<uint64_t>(c.arg(0) + sizeof(uint64_t)), dispatcher_thread);

            if (!thread || k.read<uint64_t>(thread + ethread_layout::unique_process) != k.read<uint64_t>(c.arg(0)))
            {
                return status(status_invalid_cid);
            }

            if (c.arg(1))
            {
                write_out<uint64_t>(c, c.arg(1), k.read<uint64_t>(thread + ethread_layout::process));
            }

            write_out<uint64_t>(c, c.arg(2), thread);

            return status(status_success);
        }

        uint64_t ps_get_version(api_call& c)
        {
            const auto peb = c.win_emu.process.peb64.value();
            write_out<uint32_t>(c, c.arg(0), c.kernel.read<uint32_t>(peb + 0x118));
            write_out<uint32_t>(c, c.arg(1), c.kernel.read<uint32_t>(peb + 0x11C));
            write_out<uint32_t>(c, c.arg(2), c.kernel.read<uint16_t>(peb + 0x120));

            return 0;
        }

        // PsCreateSystemThread(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle, ClientId, StartRoutine,
        // StartContext): a thread of the System process, or of the process a handle names - which here is the
        // program, the one process there are handles to.
        uint64_t ps_create_system_thread(api_call& c)
        {
            const auto thread_handle = queue_call(c, c.arg(5), {c.arg(6)}, true, c.arg(3) != 0);
            write_out<uint64_t>(c, c.arg(0), thread_handle.bits);

            if (const auto client_id = c.arg(4))
            {
                const auto* thread = c.win_emu.process.threads.get(thread_handle);
                const auto object = thread ? c.kernel.thread_object(thread->id) : 0;

                c.kernel.write<uint64_t>(
                    client_id, object ? c.kernel.read<uint64_t>(object + ethread_layout::unique_process) : 0
                );

                c.kernel.write<uint64_t>(client_id + 8, thread ? thread->id : 0);
            }

            c.kernel.log().info(
                "PsCreateSystemThread: start routine 0x%" PRIx64 ", context 0x%" PRIx64 "\n", c.arg(5), c.arg(6)
            );

            return status(status_success);
        }

        uint64_t ps_terminate_system_thread(api_call& c)
        {
            auto& thread = c.vcpu.thread();
            c.kernel.frames.erase(thread.id);
            c.win_emu.process.terminate_thread(c.win_emu, thread, static_cast<NTSTATUS>(c.arg(0)));
            c.kernel.refresh_cid_table();
            c.win_emu.yield_thread(c.vcpu);
            c.deferred = true;

            return 0;
        }

        using notify_kind = driver_manager::impl::notify_kind;

        // Adds or takes back a routine that is told of processes, threads or images. The statuses are the kernel's.
        uint64_t change_notify_routine(
            api_call& c,
            const char* what,
            const notify_kind kind,
            const uint64_t routine,
            const bool remove,
            const bool needs_integrity_check = false
        )
        {
            const auto is_process = kind == notify_kind::process || kind == notify_kind::process_extended;

            const auto result = remove ? c.kernel.remove_notify_routine(is_process, kind, routine)
                                       : c.kernel.add_notify_routine(kind, routine, needs_integrity_check);

            c.kernel.log().info(
                "Driver %s the routine for %s at 0x%" PRIx64 ": 0x%08X\n",
                remove ? "took back" : "registered",
                what,
                routine,
                static_cast<uint32_t>(result)
            );

            return status(result);
        }

        uint64_t ps_set_create_process_notify_routine(api_call& c)
        {
            return change_notify_routine(c, "processes", notify_kind::process, c.arg(0), c.arg(1) != 0);
        }

        uint64_t ps_set_create_process_notify_routine_ex(api_call& c)
        {
            return change_notify_routine(c, "processes", notify_kind::process_extended, c.arg(0), c.arg(1) != 0, true);
        }

        uint64_t ps_set_create_process_notify_routine_ex2(api_call& c)
        {
            // PsCreateProcessNotifySubsystems is the one kind there is.
            if (c.arg(0) != 0)
            {
                return status(status_invalid_parameter);
            }

            return change_notify_routine(c, "processes", notify_kind::process_extended, c.arg(1), c.arg(2) != 0, true);
        }

        uint64_t ps_set_create_thread_notify_routine(api_call& c)
        {
            return change_notify_routine(c, "threads", notify_kind::thread, c.arg(0), false);
        }

        uint64_t ps_set_create_thread_notify_routine_ex(api_call& c)
        {
            // PsCreateThreadNotifyNonSystem or PsCreateThreadNotifySubsystems
            if (c.arg(0) > 1)
            {
                return status(status_invalid_parameter);
            }

            return change_notify_routine(c, "threads", notify_kind::thread, c.arg(1), false);
        }

        uint64_t ps_remove_create_thread_notify_routine(api_call& c)
        {
            return change_notify_routine(c, "threads", notify_kind::thread, c.arg(0), true);
        }

        uint64_t ps_set_load_image_notify_routine(api_call& c)
        {
            return change_notify_routine(c, "images", notify_kind::image, c.arg(0), false);
        }

        uint64_t ps_remove_load_image_notify_routine(api_call& c)
        {
            return change_notify_routine(c, "images", notify_kind::image, c.arg(0), true);
        }

        // The callbacks for handles and for the registry are kept, called and taken back in kernel_callbacks.cpp.
        uint64_t ob_register_callbacks(api_call& c)
        {
            return status(c.kernel.register_object_callbacks(c.arg(0), c.arg(1)));
        }

        uint64_t ob_unregister_callbacks(api_call& c)
        {
            c.kernel.unregister_object_callbacks(c.arg(0));
            return 0;
        }

        // (Function, Context, Cookie)
        uint64_t cm_register_callback(api_call& c)
        {
            return status(c.kernel.register_registry_callback(c.arg(0), std::nullopt, c.arg(1), c.arg(2)));
        }

        // (Function, Altitude, Driver, Context, Cookie, Reserved)
        uint64_t cm_register_callback_ex(api_call& c)
        {
            auto& k = c.kernel;

            return status(k.register_registry_callback(
                c.arg(0), c.arg(1) ? k.read_unicode_string(c.arg(1)) : std::u16string{}, c.arg(3), c.arg(4)
            ));
        }

        uint64_t cm_unregister_callback(api_call& c)
        {
            return status(c.kernel.unregister_registry_callback(c.arg(0)));
        }

        // The version of the registry's callbacks: 1.1 since Windows Vista.
        uint64_t cm_get_callback_version(api_call& c)
        {
            write_out<uint32_t>(c, c.arg(0), 1);
            write_out<uint32_t>(c, c.arg(1), 1);

            return 0;
        }

        // CmCallbackGetKeyObjectID and CmCallbackGetKeyObjectIDEx: what tells one key from another, and the key's name.
        // (Cookie, Object, ObjectID, ObjectName)
        uint64_t cm_callback_get_key_object_id(api_call& c)
        {
            const auto object = c.arg(1);

            if (!c.kernel.key_object_addresses.contains(object))
            {
                return status(status_invalid_parameter);
            }

            write_out<uint64_t>(c, c.arg(2), object);
            write_out<uint64_t>(c, c.arg(3), object + 0x30);

            return status(status_success);
        }

        // The object of a handle that names no process or thread, the same each time it is asked for.
        uint64_t object_of_handle(driver_manager::impl& k, const uint64_t handle_value)
        {
            return k.handle_object(handle_value);
        }

        uint64_t object_for_handle(api_call& c, const uint64_t handle_value, const uint64_t object_type)
        {
            auto& k = c.kernel;
            const auto process_type = k.read<uint64_t>(export_address(c, "PsProcessType"));
            const auto thread_type = k.read<uint64_t>(export_address(c, "PsThreadType"));

            if (handle_value == ~uint64_t{0})
            {
                return k.current_process;
            }

            if (handle_value == ~uint64_t{1})
            {
                return k.thread_object(c.thread_id());
            }

            handle value{};
            value.bits = handle_value;

            if (const auto* thread = c.win_emu.process.threads.get(value))
            {
                return k.thread_object(thread->id);
            }

            if (object_type && object_type == process_type)
            {
                return k.current_process;
            }

            if (object_type && object_type == thread_type)
            {
                return k.thread_object(c.thread_id());
            }

            return object_of_handle(k, handle_value);
        }

        // The handle an object was referenced from (ObReferenceObjectByHandle). A file object has one for as long as
        // a driver holds it, whether or not the one it was referenced from is still open.
        std::optional<uint64_t> handle_of_object(api_call& c, const uint64_t object)
        {
            if (const auto file = c.kernel.file_handle(object))
            {
                return file;
            }

            for (const auto& [handle_value, referenced] : c.kernel.objects_by_handle)
            {
                if (referenced == object)
                {
                    return handle_value;
                }
            }

            return std::nullopt;
        }

        // (FileObject, FileInformationClass, Length, FileInformation, ReturnedLength): what the file system answers for
        // the file, which is what NtQueryInformationFile answers for the handle the object was referenced from.
        uint64_t io_query_file_information(api_call& c)
        {
            auto& k = c.kernel;
            const auto handle_value = handle_of_object(c, c.arg(0));
            const auto query = k.find_ntdll_export("NtQueryInformationFile");

            if (!handle_value || !query)
            {
                return status(status_invalid_parameter);
            }

            const auto status_block = k.allocate(16);
            const auto returned = c.arg(4);
            const std::vector<uint64_t> arguments{*handle_value, status_block, c.arg(3), c.arg(2), c.arg(1)};

            k.call(
                c.vcpu,
                query,
                arguments,
                c.return_address(),
                [&k, status_block, returned](vcpu_context& vcpu, const uint64_t result) {
                    if (returned)
                    {
                        k.write<uint32_t>(returned, static_cast<uint32_t>(k.read<uint64_t>(status_block + 8)));
                    }

                    k.free(status_block);
                    vcpu.x64_cpu().reg(x86_register::rax, result);
                },
                true
            );

            c.deferred = true;

            return 0;
        }

        // (SectionObject, DesiredAccess, ObjectAttributes, MaximumSize, SectionPageProtection, AllocationAttributes,
        // FileHandle, FileObject): NtCreateSection, on the handle the file object was referenced from when the caller
        // gives no handle. The section is the object of the handle it gets.
        uint64_t mm_create_section(api_call& c)
        {
            auto& k = c.kernel;
            auto file = c.arg(6);

            if (!file && c.arg(7))
            {
                file = handle_of_object(c, c.arg(7)).value_or(0);
            }

            const auto create = k.find_ntdll_export("NtCreateSection");

            if (!create)
            {
                return status(status_not_implemented);
            }

            const auto handle_slot = k.allocate(sizeof(uint64_t));
            const auto object_out = c.arg(0);
            const std::vector<uint64_t> arguments{handle_slot, c.arg(1), c.arg(2), c.arg(3), c.arg(4), c.arg(5), file};

            k.call(
                c.vcpu,
                create,
                arguments,
                c.return_address(),
                [&k, handle_slot, object_out](vcpu_context& vcpu, const uint64_t result) {
                    if (static_cast<int32_t>(result) >= 0)
                    {
                        k.write<uint64_t>(object_out, object_of_handle(k, k.read<uint64_t>(handle_slot)));
                    }

                    k.free(handle_slot);
                    vcpu.x64_cpu().reg(x86_register::rax, result);
                },
                true
            );

            c.deferred = true;

            return 0;
        }

        template <typename T>
        T file_field(const std::vector<std::byte>& file, const uint64_t offset)
        {
            T value{};

            if (offset <= file.size() && sizeof(T) <= file.size() - offset)
            {
                std::memcpy(&value, file.data() + offset, sizeof(T));
            }

            return value;
        }

        // What a view of a section shows, and the parts of it that are not read-only as start, size and protection.
        struct view_contents
        {
            std::vector<std::byte> bytes{};
            std::vector<std::tuple<uint64_t, uint64_t, memory_permission>> parts{};
        };

        // An image as a view of its section shows it: the headers, and each section where its header puts it.
        std::optional<view_contents> lay_out_image(const std::vector<std::byte>& file)
        {
            constexpr uint64_t page = 0x1000;
            constexpr uint32_t section_executes = 0x20000000;
            constexpr uint32_t section_writes = 0x80000000;

            const auto headers = uint64_t{file_field<uint32_t>(file, 0x3C)};

            if (file_field<uint16_t>(file, 0) != 0x5A4D || file_field<uint32_t>(file, headers) != 0x4550)
            {
                return std::nullopt;
            }

            const auto optional_header = headers + 24;

            const auto image_size = (uint64_t{file_field<uint32_t>(file, optional_header + 56)} + page - 1)
                & ~(page - 1);

            if (!image_size || image_size > 0x10000000)
            {
                return std::nullopt;
            }

            view_contents view{};
            view.bytes.resize(static_cast<size_t>(image_size));

            const auto header_size = std::min<uint64_t>(
                {file_field<uint32_t>(file, optional_header + 60), file.size(), image_size}
            );

            std::memcpy(view.bytes.data(), file.data(), static_cast<size_t>(header_size));

            const auto table = optional_header + file_field<uint16_t>(file, headers + 20);

            for (uint64_t i = 0; i < file_field<uint16_t>(file, headers + 6); ++i)
            {
                const auto section = table + i * 40;
                const auto virtual_size = uint64_t{file_field<uint32_t>(file, section + 8)};
                const auto address = uint64_t{file_field<uint32_t>(file, section + 12)};
                const auto raw_size = uint64_t{file_field<uint32_t>(file, section + 16)};
                const auto raw = uint64_t{file_field<uint32_t>(file, section + 20)};
                const auto characteristics = file_field<uint32_t>(file, section + 36);

                if (address >= image_size)
                {
                    continue;
                }

                const auto in_file = raw < file.size() ? file.size() - raw : 0;

                const auto count = std::min<uint64_t>(
                    {raw_size, virtual_size ? virtual_size : raw_size, image_size - address, in_file}
                );

                if (count)
                {
                    std::memcpy(view.bytes.data() + address, file.data() + raw, static_cast<size_t>(count));
                }

                const auto writes = (characteristics & section_writes) != 0;
                const auto executes = (characteristics & section_executes) != 0;

                if (writes || executes)
                {
                    const auto size = std::min(
                        (std::max(virtual_size, raw_size) + page - 1) & ~(page - 1), image_size - address
                    );

                    auto protection = memory_permission::read_exec;

                    if (writes)
                    {
                        protection = executes ? memory_permission::all : memory_permission::read_write;
                    }

                    view.parts.emplace_back(address, size, protection);
                }
            }

            return view;
        }

        // A view of a section in the kernel half, from an offset of the section. The memory is the view's own: what is
        // written through one view of a section does not show through another.
        uint64_t map_system_view(
            api_call& c,
            const uint64_t section_object,
            const uint64_t base_out,
            const uint64_t size_out,
            const uint64_t offset
        )
        {
            auto& k = c.kernel;
            constexpr uint64_t page = 0x1000;

            handle section_handle{};
            section_handle.bits = handle_of_object(c, section_object).value_or(0);

            const auto* section = c.win_emu.process.sections.get(section_handle);

            if (!section || (offset & (page - 1)) != 0)
            {
                return status(status_invalid_parameter);
            }

            view_contents view{};
            auto protection = try_map_nt_to_emulator_protection(section->section_page_protection);

            if (section->file_name.empty())
            {
                view.bytes.resize(static_cast<size_t>((section->maximum_size + page - 1) & ~(page - 1)));
            }
            else
            {
                std::vector<std::byte> file{};

                if (!c.win_emu.file_sys.read_file(section->file_name, &file))
                {
                    return status(status_invalid_parameter);
                }

                if (section->is_image())
                {
                    auto image = lay_out_image(file);

                    if (!image)
                    {
                        return status(status_invalid_image_format);
                    }

                    view = std::move(*image);
                    protection = memory_permission::read;
                }
                else
                {
                    view.bytes = std::move(file);
                    view.bytes.resize(static_cast<size_t>((view.bytes.size() + page - 1) & ~(page - 1)));
                }
            }

            const auto requested = (k.read<uint64_t>(size_out) + page - 1) & ~(page - 1);

            if (offset >= view.bytes.size() || requested > view.bytes.size() - offset)
            {
                return status(status_invalid_view_size);
            }

            const auto size = requested ? requested : view.bytes.size() - offset;
            const auto base = k.reserve_image_range(static_cast<size_t>(size));

            if (!k.kernel_memory().allocate_memory(base, static_cast<size_t>(size), memory_permission::read_write))
            {
                return status(status_insufficient_resources);
            }

            c.win_emu.memory.write_memory(base, view.bytes.data() + offset, static_cast<size_t>(size));

            if (protection && !is_writable(protection->common))
            {
                k.kernel_memory().protect_memory(base, static_cast<size_t>(size), *protection);
            }

            for (const auto& [start, length, access] : view.parts)
            {
                if (start >= offset && start - offset < size)
                {
                    k.kernel_memory().protect_memory(
                        base + start - offset, static_cast<size_t>(std::min(length, size - (start - offset))), access
                    );
                }
            }

            k.system_views.emplace(base, size);
            k.write<uint64_t>(base_out, base);
            k.write<uint64_t>(size_out, size);

            return status(status_success);
        }

        // (Section, MappedBase, ViewSize)
        uint64_t mm_map_view_in_system_space(api_call& c)
        {
            return map_system_view(c, c.arg(0), c.arg(1), c.arg(2), 0);
        }

        // (Section, MappedBase, ViewSize, SectionOffset, Flags)
        uint64_t mm_map_view_in_system_space_ex(api_call& c)
        {
            const auto offset = c.arg(3) ? c.kernel.read<uint64_t>(c.arg(3)) : 0;
            return map_system_view(c, c.arg(0), c.arg(1), c.arg(2), offset);
        }

        uint64_t mm_unmap_view_in_system_space(api_call& c)
        {
            auto& k = c.kernel;
            const auto view = k.system_views.find(c.arg(0));

            if (view == k.system_views.end())
            {
                return status(status_not_mapped_view);
            }

            k.release_frames(view->first, view->second);
            k.kernel_memory().release_memory(view->first, static_cast<size_t>(view->second));
            k.system_views.erase(view);

            return status(status_success);
        }

        // (SectionObject, Process, BaseAddress, ZeroBits, CommitSize, SectionOffset, ViewSize, InheritDisposition,
        // AllocationType, Win32Protect): NtMapViewOfSection on the section's handle. The program's is the only address
        // space with a user half, so the view is there whichever process is named.
        uint64_t mm_map_view_of_section(api_call& c)
        {
            auto& k = c.kernel;
            const auto section_handle = handle_of_object(c, c.arg(0));
            const auto map = k.find_ntdll_export("NtMapViewOfSection");

            if (!section_handle || !map)
            {
                return status(status_invalid_parameter);
            }

            const std::vector<uint64_t> arguments{
                *section_handle,
                ~uint64_t{0},
                c.arg(2),
                c.arg(3),
                c.arg(4),
                c.arg(5),
                c.arg(6),
                c.arg(7),
                c.arg(8),
                c.arg(9),
            };

            return call_and_return(c, map, arguments);
        }

        // ObReferenceObjectByHandle: the object of a handle that is open, when it is of the type that was asked for. A
        // file's object is held from then on (kernel_file_objects.cpp).
        uint64_t reference_by_handle(api_call& c, const uint64_t object_out)
        {
            auto& k = c.kernel;
            const auto wanted_type = c.arg(2);
            const auto object = object_for_handle(c, c.arg(0), wanted_type);
            const auto type = object ? k.type_of_object(object) : 0;

            if (!object || (wanted_type && type && type != wanted_type))
            {
                write_out<uint64_t>(c, object_out, 0);
                return status(object ? status_object_type_mismatch : status_invalid_handle);
            }

            k.reference_file_object(object);
            write_out<uint64_t>(c, object_out, object);

            return status(status_success);
        }

        uint64_t ob_reference_object_by_handle(api_call& c)
        {
            return reference_by_handle(c, c.arg(4));
        }

        uint64_t ob_reference_object_by_handle_with_tag(api_call& c)
        {
            return reference_by_handle(c, c.arg(5));
        }

        uint64_t ob_open_object_by_pointer(api_call& c)
        {
            const auto object = c.arg(0);
            uint64_t value{};

            if (object == c.kernel.current_process)
            {
                value = ~uint64_t{0};
            }
            else if (object == c.kernel.thread_object(c.thread_id()))
            {
                value = ~uint64_t{1};
            }
            else
            {
                return status(status_not_implemented);
            }

            write_out<uint64_t>(c, c.arg(6), value);

            return status(status_success);
        }

        uint64_t ke_initialize_event(api_call& c)
        {
            auto& k = c.kernel;
            const auto event = c.arg(0);

            k.write<uint8_t>(event + dispatcher_header_layout::type, static_cast<uint8_t>(c.arg(1) & 1));
            k.write<uint8_t>(event + 2, 6);
            k.write<int32_t>(event + dispatcher_header_layout::signal_state, c.arg(2) ? 1 : 0);

            k.write<uint64_t>(
                event + dispatcher_header_layout::wait_list_head, event + dispatcher_header_layout::wait_list_head
            );

            k.write<uint64_t>(
                event + dispatcher_header_layout::wait_list_head + 8, event + dispatcher_header_layout::wait_list_head
            );

            return 0;
        }

        uint64_t set_signal_state(api_call& c, const int32_t value)
        {
            const auto address = c.arg(0) + dispatcher_header_layout::signal_state;
            const auto previous = c.kernel.read<int32_t>(address);

            c.kernel.write<int32_t>(address, value);

            return static_cast<uint32_t>(previous);
        }

        uint64_t ke_set_event(api_call& c)
        {
            return set_signal_state(c, 1);
        }

        uint64_t ke_reset_event(api_call& c)
        {
            return set_signal_state(c, 0);
        }

        uint64_t ke_clear_event(api_call& c)
        {
            set_signal_state(c, 0);
            return 0;
        }

        uint64_t io_create_event(api_call& c, const uint8_t type)
        {
            const auto event = c.kernel.allocate(0x18);
            c.kernel.write<uint8_t>(event + dispatcher_header_layout::type, type);
            c.kernel.write<int32_t>(event + dispatcher_header_layout::signal_state, 1);
            write_out<uint64_t>(c, c.arg(1), 0);

            return event;
        }

        uint64_t io_create_synchronization_event(api_call& c)
        {
            return io_create_event(c, synchronization_event);
        }

        uint64_t io_create_notification_event(api_call& c)
        {
            return io_create_event(c, notification_event);
        }

        // KMUTANT: free at a signal state of 1. The thread that owns it takes it again and again, each time one lower.
        void initialize_mutant(api_call& c, const uint64_t mutant, const bool owned, const uint8_t apc_disable)
        {
            auto& k = c.kernel;
            k.write<uint8_t>(mutant + dispatcher_header_layout::type, dispatcher_mutant);
            k.write<uint8_t>(mutant + 2, mutant_layout::size / 4);
            k.write<int32_t>(mutant + dispatcher_header_layout::signal_state, owned ? 0 : 1);

            k.write<uint64_t>(
                mutant + dispatcher_header_layout::wait_list_head, mutant + dispatcher_header_layout::wait_list_head
            );

            k.write<uint64_t>(
                mutant + dispatcher_header_layout::wait_list_head + 8, mutant + dispatcher_header_layout::wait_list_head
            );

            k.write<uint64_t>(mutant + mutant_layout::owner_thread, owned ? k.thread_object(c.thread_id()) : 0);
            k.write<uint8_t>(mutant + mutant_layout::abandoned, 0);
            k.write<uint8_t>(mutant + mutant_layout::apc_disable, apc_disable);
        }

        uint64_t ke_initialize_mutex(api_call& c)
        {
            initialize_mutant(c, c.arg(0), false, 1);
            return 0;
        }

        uint64_t ke_initialize_mutant(api_call& c)
        {
            initialize_mutant(c, c.arg(0), c.arg(1) != 0, 0);
            return 0;
        }

        uint64_t ke_release_mutex(api_call& c)
        {
            auto& k = c.kernel;
            const auto address = c.arg(0) + dispatcher_header_layout::signal_state;
            const auto previous = k.read<int32_t>(address);
            const auto state = std::min(previous + 1, 1);

            k.write<int32_t>(address, state);

            if (state == 1)
            {
                k.write<uint64_t>(c.arg(0) + mutant_layout::owner_thread, 0);
            }

            return static_cast<uint32_t>(previous);
        }

        uint64_t ke_initialize_semaphore(api_call& c)
        {
            c.kernel.write<uint8_t>(c.arg(0) + dispatcher_header_layout::type, 5);
            c.kernel.write<int32_t>(c.arg(0) + dispatcher_header_layout::signal_state, static_cast<int32_t>(c.arg(1)));
            c.kernel.write<int32_t>(c.arg(0) + 0x18, static_cast<int32_t>(c.arg(2)));

            return 0;
        }

        uint64_t ke_release_semaphore(api_call& c)
        {
            const auto address = c.arg(0) + dispatcher_header_layout::signal_state;
            const auto previous = c.kernel.read<int32_t>(address);

            c.kernel.write<int32_t>(address, previous + static_cast<int32_t>(c.arg(2)));

            return static_cast<uint32_t>(previous);
        }

        // Whether a wait for the object could end now, which a thread that waits asks again and again without taking
        // the object: the same as try_acquire answers, which takes it.
        bool is_signaled(driver_manager::impl& k, const uint64_t object, const uint32_t thread_id)
        {
            const auto type = k.read<uint8_t>(object + dispatcher_header_layout::type);
            const auto state = k.read<int32_t>(object + dispatcher_header_layout::signal_state);

            switch (type)
            {
            case notification_event:
            case synchronization_event:
            case 5: // Semaphore
            case 8: // NotificationTimer
            case 9: // SynchronizationTimer
                return state > 0;

            case dispatcher_mutant:
                return state > 0
                    || k.read<uint64_t>(object + mutant_layout::owner_thread) == k.thread_object(thread_id);

            case dispatcher_thread: {
                const auto id = static_cast<uint32_t>(k.read<uint64_t>(object + ethread_layout::unique_thread));
                const auto entry = k.win_emu.process.thread_handles_by_id.find(id);

                if (entry == k.win_emu.process.thread_handles_by_id.end())
                {
                    return true;
                }

                const auto* thread = k.win_emu.process.threads.get(entry->second);

                return !thread || thread->exit_status.has_value();
            }

            case dispatcher_process:
                return false;

            default:
                return true;
            }
        }

        // Takes the object if it is signaled, as a satisfied wait does.
        bool try_acquire(api_call& c, const uint64_t object)
        {
            auto& k = c.kernel;
            const auto type = k.read<uint8_t>(object + dispatcher_header_layout::type);
            const auto state_address = object + dispatcher_header_layout::signal_state;
            const auto state = k.read<int32_t>(state_address);

            switch (type)
            {
            case notification_event:
            case 8: // NotificationTimer
                return state > 0;

            case synchronization_event:
            case 9: // SynchronizationTimer
                if (state > 0)
                {
                    k.write<int32_t>(state_address, 0);
                    return true;
                }

                return false;

            case dispatcher_mutant: {
                const auto thread = k.thread_object(c.thread_id());

                if (state <= 0 && k.read<uint64_t>(object + mutant_layout::owner_thread) != thread)
                {
                    return false;
                }

                k.write<int32_t>(state_address, state - 1);
                k.write<uint64_t>(object + mutant_layout::owner_thread, thread);

                return true;
            }

            case 5: // Semaphore
                if (state > 0)
                {
                    k.write<int32_t>(state_address, state - 1);
                    return true;
                }

                return false;

            case dispatcher_thread: {
                const auto id = static_cast<uint32_t>(k.read<uint64_t>(object + ethread_layout::unique_thread));
                const auto entry = c.win_emu.process.thread_handles_by_id.find(id);

                if (entry == c.win_emu.process.thread_handles_by_id.end())
                {
                    return true;
                }

                const auto* thread = c.win_emu.process.threads.get(entry->second);

                return !thread || thread->exit_status.has_value();
            }

            case dispatcher_process:
                return false;

            default:
                return true;
            }
        }

        // An unsatisfied wait parks its thread until the caller's condition holds or the timeout expires, and the stub
        // then runs again.
        uint64_t wait_or_retry(api_call& c, const uint64_t timeout_address)
        {
            auto& k = c.kernel;
            const auto thread_id = c.thread_id();

            if (timeout_address)
            {
                const auto timeout = k.read<int64_t>(timeout_address);
                const auto now = kuser_qword(c, 0x8);

                if (timeout >= 0)
                {
                    k.wait_deadlines.erase(thread_id);
                    return status(status_timeout);
                }

                const auto deadline =
                    k.wait_deadlines.try_emplace(thread_id, now + static_cast<uint64_t>(-timeout)).first->second;

                if (now >= deadline)
                {
                    k.wait_deadlines.erase(thread_id);
                    return status(status_timeout);
                }

                c.wait_until = time_of_interrupt_time(deadline);
            }

            c.retry = true;

            return 0;
        }

        // KeWaitForSingleObject(Object, WaitReason, WaitMode, Alertable, Timeout)
        uint64_t ke_wait_for_single_object(api_call& c)
        {
            c.wait_reason = static_cast<uint8_t>(c.arg(1));
            c.wait_mode = static_cast<int8_t>(c.arg(2));
            c.wait_alertable = (c.arg(3) & 0xFF) != 0;

            if (try_acquire(c, c.arg(0)))
            {
                c.kernel.wait_deadlines.erase(c.thread_id());
                return status(status_success);
            }

            c.wait_condition = [&k = c.kernel, object = c.arg(0), thread_id = c.thread_id()] {
                return is_signaled(k, object, thread_id);
            };

            return wait_or_retry(c, c.arg(4));
        }

        uint64_t ke_wait_for_multiple_objects(api_call& c)
        {
            auto& k = c.kernel;
            const auto count = static_cast<uint32_t>(c.arg(0));
            const auto objects = c.arg(1);
            const bool wait_any = c.arg(2) == 1;

            c.wait_reason = static_cast<uint8_t>(c.arg(3));
            c.wait_mode = static_cast<int8_t>(c.arg(4));
            c.wait_alertable = (c.arg(5) & 0xFF) != 0;

            if (wait_any)
            {
                for (uint32_t i = 0; i < count; ++i)
                {
                    if (try_acquire(c, k.read<uint64_t>(objects + i * 8)))
                    {
                        k.wait_deadlines.erase(c.thread_id());
                        return i;
                    }
                }
            }
            else
            {
                bool all = true;

                for (uint32_t i = 0; i < count && all; ++i)
                {
                    const auto object = k.read<uint64_t>(objects + i * 8);
                    const auto type = k.read<uint8_t>(object + dispatcher_header_layout::type);

                    all = (type == synchronization_event || type == 2 || type == 5)
                        ? k.read<int32_t>(object + dispatcher_header_layout::signal_state) > 0
                        : try_acquire(c, object);
                }

                if (all)
                {
                    for (uint32_t i = 0; i < count; ++i)
                    {
                        try_acquire(c, k.read<uint64_t>(objects + i * 8));
                    }

                    k.wait_deadlines.erase(c.thread_id());

                    return status(status_success);
                }
            }

            std::vector<uint64_t> awaited{};
            awaited.reserve(count);

            for (uint32_t i = 0; i < count; ++i)
            {
                awaited.push_back(k.read<uint64_t>(objects + i * 8));
            }

            c.wait_condition = [&k, awaited = std::move(awaited), wait_any, thread_id = c.thread_id()] {
                const auto signaled = [&](const uint64_t object) {
                    return is_signaled(k, object, thread_id);
                };

                return wait_any ? std::ranges::any_of(awaited, signaled) : std::ranges::all_of(awaited, signaled);
            };

            return wait_or_retry(c, c.arg(6));
        }

        uint64_t ke_delay_execution_thread(api_call& c)
        {
            const auto interval = c.arg(2);

            c.wait_reason = wait_delay_execution;
            c.wait_mode = static_cast<int8_t>(c.arg(0));
            c.wait_alertable = (c.arg(1) & 0xFF) != 0;

            if (!interval || c.kernel.read<int64_t>(interval) >= 0)
            {
                return status(status_success);
            }

            // Nothing ends a delay but its time.
            c.wait_condition = [] {
                return false;
            };

            const auto result = wait_or_retry(c, interval);

            return result == status(status_timeout) ? status(status_success) : result;
        }

        uint64_t ke_get_current_irql(api_call& c)
        {
            return c.cpu.reg(x86_register::cr8) & 0xF;
        }

        uint64_t raise_irql(api_call& c, const uint64_t level)
        {
            const auto previous = c.cpu.reg(x86_register::cr8) & 0xF;

            c.cpu.reg(x86_register::cr8, level);

            return previous;
        }

        uint64_t kf_raise_irql(api_call& c)
        {
            return raise_irql(c, c.arg(0) & 0xF);
        }

        uint64_t ke_raise_irql_to_dpc_level(api_call& c)
        {
            return raise_irql(c, 2);
        }

        uint64_t ke_raise_irql_to_synch_level(api_call& c)
        {
            return raise_irql(c, 12);
        }

        uint64_t ke_lower_irql(api_call& c)
        {
            c.cpu.reg(x86_register::cr8, c.arg(0) & 0xF);
            return 0;
        }

        uint64_t ke_query_system_time(api_call& c)
        {
            write_out<uint64_t>(c, c.arg(0), kuser_qword(c, 0x14));
            return 0;
        }

        uint64_t ke_query_tick_count(api_call& c)
        {
            write_out<uint64_t>(c, c.arg(0), kuser_qword(c, 0x320));
            return 0;
        }

        uint64_t ke_query_interrupt_time(api_call& c)
        {
            return kuser_qword(c, 0x8);
        }

        uint64_t ke_query_interrupt_time_precise(api_call& c)
        {
            const auto time = kuser_qword(c, 0x8);
            write_out<uint64_t>(c, c.arg(0), time);

            return time;
        }

        uint64_t ke_query_performance_counter(api_call& c)
        {
            write_out<uint64_t>(c, c.arg(0), 10'000'000);
            return kuser_qword(c, 0x8);
        }

        uint64_t ex_system_time_to_local_time(api_call& c)
        {
            write_out<uint64_t>(c, c.arg(1), c.kernel.read<uint64_t>(c.arg(0)));
            return 0;
        }

        // KeGetCurrentProcessorNumberEx(ProcNumber): the processor the thread is on, and for the caller that asks a
        // PROCESSOR_NUMBER of it - the group, which is the only one, and the number in it.
        uint64_t ke_get_current_processor_number_ex(api_call& c)
        {
            const auto processor = c.vcpu.current_processor();
            write_out<uint32_t>(c, c.arg(0), (processor & 0xFF) << 16);

            return processor;
        }

        uint64_t processor_mask(api_call& c)
        {
            const auto count = c.win_emu.processor_count();
            return count >= 64 ? ~uint64_t{0} : (uint64_t{1} << count) - 1;
        }

        uint64_t processor_count(api_call& c)
        {
            return c.win_emu.processor_count();
        }

        uint64_t ke_query_active_processor_count(api_call& c)
        {
            write_out<uint64_t>(c, c.arg(0), processor_mask(c));
            return c.win_emu.processor_count();
        }

        // KeIpiGenericCall(BroadcastFunction, Context): the routine runs at IPI_LEVEL on every processor, and what it
        // returns on the processor that asked is the call's result. Here the processors run it one after the other,
        // the asking one last, each as the processor it is: the thread is taken from one to the next.
        void broadcast_to(
            vcpu_context& vcpu,
            driver_manager::impl& kernel,
            const uint64_t function,
            const uint64_t context,
            const uint64_t resume_address,
            const uint64_t level_before,
            const uint32_t home,
            const uint32_t turn
        )
        {
            constexpr uint64_t ipi_level = 14;

            const auto count = static_cast<uint32_t>(kernel.win_emu.processor_count());
            const auto last = turn + 1 >= count;

            kernel.move_to_processor(vcpu, (home + 1 + turn) % count);

            kernel.call(
                vcpu,
                function,
                std::array{context},
                resume_address,
                [&kernel, function, context, resume_address, level_before, home, turn, last](
                    vcpu_context& returning, const uint64_t result
                ) {
                    auto& cpu = returning.x64_cpu();

                    if (!last)
                    {
                        broadcast_to(
                            returning, kernel, function, context, resume_address, level_before, home, turn + 1
                        );

                        return;
                    }

                    cpu.reg(x86_register::cr8, level_before);
                    cpu.reg(x86_register::rax, result);
                },
                true
            );

            vcpu.x64_cpu().reg(x86_register::cr8, ipi_level);
        }

        uint64_t ke_ipi_generic_call(api_call& c)
        {
            broadcast_to(
                c.vcpu,
                c.kernel,
                c.arg(0),
                c.arg(1),
                c.return_address(),
                c.cpu.reg(x86_register::cr8),
                c.vcpu.current_processor(),
                0
            );

            c.deferred = true;

            return 0;
        }

        // KeSetSystemAffinityThreadEx(Affinity) and its kin: the thread runs on the processors of the mask from now
        // on, until it reverts to the processors the program gave it.
        uint64_t ke_set_system_affinity_thread_ex(api_call& c)
        {
            return c.kernel.set_system_affinity(c.vcpu, c.arg(0) & processor_mask(c));
        }

        uint64_t ke_set_system_affinity_thread(api_call& c)
        {
            c.kernel.set_system_affinity(c.vcpu, c.arg(0) & processor_mask(c));
            return 0;
        }

        uint64_t ke_revert_to_user_affinity_thread_ex(api_call& c)
        {
            c.kernel.revert_system_affinity(c.vcpu, c.arg(0) & processor_mask(c));
            return 0;
        }

        uint64_t ke_revert_to_user_affinity_thread(api_call& c)
        {
            c.kernel.revert_system_affinity(c.vcpu, 0);
            return 0;
        }

        // KeSetSystemGroupAffinityThread(Affinity, PreviousAffinity) and KeRevertToUserGroupAffinityThread: the same
        // with a GROUP_AFFINITY, a mask in the one group there is.
        uint64_t ke_set_system_group_affinity_thread(api_call& c)
        {
            const auto mask = c.arg(0) ? c.kernel.read<uint64_t>(c.arg(0)) & processor_mask(c) : 0;
            const auto previous = c.kernel.set_system_affinity(c.vcpu, mask);

            if (c.arg(1))
            {
                c.kernel.write<uint64_t>(c.arg(1), previous);
                c.kernel.write<uint64_t>(c.arg(1) + 8, 0);
            }

            return 0;
        }

        uint64_t ke_revert_to_user_group_affinity_thread(api_call& c)
        {
            c.kernel.revert_system_affinity(
                c.vcpu, c.arg(0) ? c.kernel.read<uint64_t>(c.arg(0)) & processor_mask(c) : 0
            );

            return 0;
        }

        uint64_t print_debug_string(
            api_call& c,
            const std::string_view prefix,
            const uint64_t format,
            const std::function<uint64_t(size_t)>& argument
        )
        {
            auto text = format_debug_string(c.win_emu, format, argument);

            while (!text.empty() && (text.back() == '\n' || text.back() == '\r'))
            {
                text.pop_back();
            }

            c.kernel.log().info("DbgPrint: %.*s%s\n", static_cast<int>(prefix.size()), prefix.data(), text.c_str());

            // What a driver prints is a debug string like the ones of the program.
            c.win_emu.callbacks.on_debug_string(std::string(prefix) + text);

            return 0;
        }

        uint64_t dbg_print(api_call& c)
        {
            return print_debug_string(c, {}, c.arg(0), [&](const size_t i) { return c.arg(1 + i); });
        }

        uint64_t dbg_print_ex(api_call& c)
        {
            return print_debug_string(c, {}, c.arg(2), [&](const size_t i) { return c.arg(3 + i); });
        }

        uint64_t v_dbg_print_ex(api_call& c)
        {
            const auto arguments = c.arg(3);

            return print_debug_string(c, {}, c.arg(2), [&](const size_t i) {
                return c.kernel.read<uint64_t>(arguments + i * 8);
            });
        }

        uint64_t v_dbg_print_ex_with_prefix(api_call& c)
        {
            const auto arguments = c.arg(4);
            std::string prefix{};

            for (auto address = c.arg(0); address; ++address)
            {
                const auto character = c.kernel.read<char>(address);

                if (!character || prefix.size() > 256)
                {
                    break;
                }

                prefix.push_back(character);
            }

            return print_debug_string(c, prefix, c.arg(3), [&](const size_t i) {
                return c.kernel.read<uint64_t>(arguments + i * 8);
            });
        }

        // KeCapturePersistentThreadState(Context, Thread, BugCheckCode, BugCheckParameter1-4, VirtualAddress)
        uint64_t ke_capture_persistent_thread_state(api_call& c)
        {
            const std::array<uint64_t, 4> parameters{c.arg(3), c.arg(4), c.arg(5), c.arg(6)};

            return c.kernel.capture_thread_state(
                c.vcpu,
                c.arg(0),
                c.arg(1),
                static_cast<uint32_t>(c.arg(2)),
                parameters,
                c.arg(7),
                static_cast<uint8_t>(c.cpu.reg(x86_register::cr8) & 0xF)
            );
        }

        uint64_t ke_bug_check_ex(api_call& c)
        {
            const auto code = static_cast<uint32_t>(c.arg(0));

            c.kernel.log().error(
                "Driver bug check 0x%08X (0x%" PRIx64 ", 0x%" PRIx64 ", 0x%" PRIx64 ", 0x%" PRIx64 ")\n",
                code,
                c.arg(1),
                c.arg(2),
                c.arg(3),
                c.arg(4)
            );

            c.win_emu.record_stop(stop_reason::syscall_exception, "Bug check 0x" + utils::string::to_hex_number(code));
            c.win_emu.stop();
            c.deferred = true;

            return 0;
        }

        uint64_t previous_mode(api_call& c)
        {
            return c.kernel.previous_mode(c.thread_id());
        }

        // The bounds of the stack kernel code runs on, which the TEB has while the thread is in the kernel.
        uint64_t io_get_stack_limits(api_call& c)
        {
            const auto teb = c.vcpu.thread().teb64->value();
            write_out<uint64_t>(c, c.arg(0), c.kernel.read<uint64_t>(teb + teb_layout::stack_limit));
            write_out<uint64_t>(c, c.arg(1), c.kernel.read<uint64_t>(teb + teb_layout::stack_base));

            return 0;
        }

        uint64_t io_get_remaining_stack_size(api_call& c)
        {
            const auto limit = c.kernel.read<uint64_t>(c.vcpu.thread().teb64->value() + teb_layout::stack_limit);
            const auto rsp = c.cpu.reg(x86_register::rsp);

            return rsp > limit ? rsp - limit : 0;
        }

        // (Number): the control block of a processor, or nothing where there is no such processor.
        uint64_t ke_query_prcb_address(api_call& c)
        {
            const auto number = static_cast<uint32_t>(c.arg(0));
            return number < c.kernel.processor_blocks.size() ? c.kernel.processor_block(number) + kpcr_layout::prcb : 0;
        }

        uint64_t se_access_check(api_call& c)
        {
            write_out<uint32_t>(c, c.arg(8), static_cast<uint32_t>(c.arg(3)));
            write_out<uint32_t>(c, c.arg(9), status_success);

            return 1;
        }

        uint64_t ex_uuid_create(api_call& c)
        {
            if (const auto uuid = c.arg(0))
            {
                std::array<uint8_t, 16> bytes{};
                auto seed = kuser_qword(c, 0x8) ^ c.kernel.next_cookie++;

                for (auto& value : bytes)
                {
                    seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
                    value = static_cast<uint8_t>(seed >> 56);
                }

                bytes[6] = static_cast<uint8_t>((bytes[6] & 0x0F) | 0x40);
                bytes[8] = static_cast<uint8_t>((bytes[8] & 0x3F) | 0x80);
                c.win_emu.memory.write_memory(uuid, bytes.data(), bytes.size());
            }

            return status(status_success);
        }

        uint64_t write_cookie_status(api_call& c, const size_t out_index)
        {
            write_out<uint64_t>(c, c.arg(out_index), c.kernel.next_cookie++);
            return status(status_success);
        }

        uint64_t etw_register(api_call& c)
        {
            return write_cookie_status(c, 3);
        }

        uint64_t initialize_lookaside(
            api_call& c,
            const uint64_t list,
            const uint64_t allocate,
            const uint64_t free,
            const uint32_t pool_type,
            const uint32_t size,
            const uint32_t tag
        )
        {
            auto& k = c.kernel;
            const std::array<std::byte, lookaside_layout::size> zeros{};

            c.win_emu.memory.write_memory(list, zeros.data(), zeros.size());

            k.write<uint32_t>(list + lookaside_layout::type, pool_type);
            k.write<uint32_t>(list + lookaside_layout::tag, tag);
            k.write<uint32_t>(list + lookaside_layout::size_field, size);

            k.write<uint64_t>(
                list + lookaside_layout::allocate, allocate ? allocate : export_address(c, "ExAllocatePoolWithTag")
            );

            k.write<uint64_t>(list + lookaside_layout::free, free ? free : export_address(c, "ExFreePool"));

            return status(status_success);
        }

        // (Lookaside, Allocate, Free, Flags, Size, Tag, Depth): the flags are bits of the pool type, POOL_NX_ALLOCATION
        // among them.
        uint64_t ex_initialize_npaged_lookaside_list(api_call& c)
        {
            initialize_lookaside(
                c,
                c.arg(0),
                c.arg(1),
                c.arg(2),
                static_cast<uint32_t>(c.arg(3)),
                static_cast<uint32_t>(c.arg(4)),
                static_cast<uint32_t>(c.arg(5))
            );

            return 0;
        }

        uint64_t ex_initialize_paged_lookaside_list(api_call& c)
        {
            initialize_lookaside(
                c,
                c.arg(0),
                c.arg(1),
                c.arg(2),
                1 | static_cast<uint32_t>(c.arg(3)),
                static_cast<uint32_t>(c.arg(4)),
                static_cast<uint32_t>(c.arg(5))
            );

            return 0;
        }

        uint64_t ex_initialize_lookaside_list_ex(api_call& c)
        {
            return initialize_lookaside(
                c,
                c.arg(0),
                c.arg(1),
                c.arg(2),
                static_cast<uint32_t>(c.arg(3)),
                static_cast<uint32_t>(c.arg(5)),
                static_cast<uint32_t>(c.arg(6))
            );
        }

        uint64_t return_zero(api_call&)
        {
            return 0;
        }

        uint64_t return_one(api_call&)
        {
            return 1;
        }

        uint64_t return_success(api_call&)
        {
            return status(status_success);
        }

        uint64_t return_pending(api_call&)
        {
            return status(status_pending);
        }

        uint64_t return_debugger_inactive(api_call&)
        {
            return status(static_cast<ntstatus>(0xC0000354));
        }

        uint64_t return_filter_version(api_call&)
        {
            return 0x100;
        }

        uint64_t return_time_increment(api_call&)
        {
            return time_increment;
        }

        uint64_t return_session_id(api_call&)
        {
            return 1;
        }

        uint64_t return_not_supported(api_call&)
        {
            return status(status_not_supported);
        }

        // --- what a framework asks of the kernel -------------------------------------------------------------------
        // The Windows Driver Frameworks library is a driver like any other, and a large one: it uses the kernel's
        // lookaside lists, timers and callbacks, hangs itself on driver objects, and talks to the plug and play and
        // power managers. There is neither of the two here, so what concerns them says so.

        uint64_t ex_allocate_from_lookaside_list(api_call& c)
        {
            const auto type = c.kernel.read<uint32_t>(c.arg(0) + lookaside_layout::type);

            return c.kernel.allocate(
                c.kernel.read<uint32_t>(c.arg(0) + lookaside_layout::size_field), true, is_executable_pool_type(type)
            );
        }

        uint64_t ex_free_to_lookaside_list(api_call& c)
        {
            c.kernel.free(c.arg(1));
            return 0;
        }

        uint64_t io_allocate_driver_object_extension(api_call& c)
        {
            auto& k = c.kernel;
            const std::pair key{c.arg(0), c.arg(1)};

            if (k.driver_extensions.contains(key))
            {
                write_out<uint64_t>(c, c.arg(3), 0);
                return status(status_object_name_collision);
            }

            const auto extension = k.allocate(c.arg(2));
            k.driver_extensions.emplace(key, extension);
            write_out<uint64_t>(c, c.arg(3), extension);

            return status(status_success);
        }

        uint64_t io_get_driver_object_extension(api_call& c)
        {
            const auto extension = c.kernel.driver_extensions.find(std::pair{c.arg(0), c.arg(1)});
            return extension == c.kernel.driver_extensions.end() ? 0 : extension->second;
        }

        // EX_TIMER: the callback and its context are all that is kept of it.
        constexpr uint64_t ex_timer_callback = 0x10;
        constexpr uint64_t ex_timer_context = 0x18;

        uint64_t ex_allocate_timer(api_call& c)
        {
            auto& k = c.kernel;
            const auto timer = k.allocate(0x80);

            k.write<uint64_t>(timer + ex_timer_callback, c.arg(0));
            k.write<uint64_t>(timer + ex_timer_context, c.arg(1));

            return timer;
        }

        uint64_t ex_set_timer(api_call& c)
        {
            // Like the kernel's other timers here it fires once, right away.
            auto& k = c.kernel;
            const auto timer = c.arg(0);

            if (const auto callback = k.read<uint64_t>(timer + ex_timer_callback))
            {
                queue_call(c, callback, {timer, k.read<uint64_t>(timer + ex_timer_context)});
            }

            return 0;
        }

        uint64_t ex_delete_timer(api_call& c)
        {
            c.kernel.free(c.arg(0));
            return 0;
        }

        // ExCreateCallback: the callback objects of \Callback, by name. The ones the kernel and the drivers of every
        // Windows create are there; opening any other fails unless the caller creates it.
        uint64_t ex_create_callback(api_call& c)
        {
            auto& k = c.kernel;
            constexpr size_t callback_object_size = 0x40;

            if (k.callback_objects.empty())
            {
                for (const std::u16string_view name : {
                         u"SetSystemTime",
                         u"SetSystemState",
                         u"PowerState",
                         u"ProcessorAdd",
                         u"Phase1InitComplete",
                         u"EnlightenmentState",
                         u"IoSessionNotifications",
                         u"IoExternalDmaUnblock",
                         u"SeImageVerificationBlockInfo",
                         u"SeImageVerificationDriverInfo",
                         u"LicensingData",
                         u"542875F90F9B47F497B64BA219CACF69",
                         u"TcpConnectionCallbackTemp",
                         u"TcpTimerStarvationCallbackTemp",
                         u"AfdTdxCallback",
                         u"NdisBindUnbind",
                     })
                {
                    k.callback_objects.emplace(
                        utils::string::to_lower(u"\\callback\\" + std::u16string(name)),
                        k.allocate_object(callback_object_size, u"Callback")
                    );
                }
            }

            const auto attributes = c.arg(1);

            const auto name_string = attributes ? k.read<uint64_t>(attributes + object_attributes_layout::object_name)
                                                : 0;

            const auto name = utils::string::to_lower(
                name_string ? k.read_unicode_string(name_string) : std::u16string{}
            );

            const auto create = static_cast<uint8_t>(c.arg(2)) != 0;
            k.log().log("ExCreateCallback(%s, create %d)\n", u16_to_u8(name).c_str(), create ? 1 : 0);

            auto object = name.empty() ? k.callback_objects.end() : k.callback_objects.find(name);

            if (object == k.callback_objects.end())
            {
                if (!create)
                {
                    return status(status_object_name_not_found);
                }

                const auto created = k.allocate_object(callback_object_size, u"Callback");

                if (name.empty())
                {
                    write_out<uint64_t>(c, c.arg(0), created);
                    return status(status_success);
                }

                object = k.callback_objects.emplace(name, created).first;
            }

            write_out<uint64_t>(c, c.arg(0), object->second);

            return status(status_success);
        }

        uint64_t allocate_registration(api_call& c)
        {
            return c.kernel.allocate(0x20);
        }

        uint64_t free_registration(api_call& c)
        {
            c.kernel.free(c.arg(0));
            return 0;
        }

        uint64_t ex_subscribe_wnf_state_change(api_call& c)
        {
            write_out<uint64_t>(c, c.arg(0), c.kernel.allocate(0x20));
            return status(status_success);
        }

        uint64_t io_register_plug_play_notification(api_call& c)
        {
            write_out<uint64_t>(c, c.arg(6), c.kernel.allocate(0x20));
            return status(status_success);
        }

        uint64_t io_query_full_driver_path(api_call& c)
        {
            auto& k = c.kernel;

            const auto driver = std::ranges::find_if(k.drivers, [&](const impl::driver_record& record) {
                return record.driver_object == c.arg(0);
            });

            if (driver == k.drivers.end() || !c.arg(1))
            {
                return status(status_invalid_parameter);
            }

            // The caller frees the buffer of the string it is handed.
            const auto path = u"\\SystemRoot\\System32\\drivers\\" + u8_to_u16(driver->name);
            const auto bytes = static_cast<uint16_t>(path.size() * 2);
            const auto buffer = k.allocate(bytes + 2);

            k.win_emu.memory.write_memory(buffer, path.data(), bytes);
            k.write<uint16_t>(c.arg(1) + unicode_string_layout::length, bytes);
            k.write<uint16_t>(c.arg(1) + unicode_string_layout::maximum_length, static_cast<uint16_t>(bytes + 2));
            k.write<uint64_t>(c.arg(1) + unicode_string_layout::buffer, buffer);

            return status(status_success);
        }

        uint64_t io_build_partial_mdl(api_call& c)
        {
            // The part of the source's buffer the target describes: same mapping, other bounds.
            auto& k = c.kernel;
            const auto source = c.arg(0);
            const auto target = c.arg(1);
            const auto address = c.arg(2);

            const auto source_start = k.read<uint64_t>(source + mdl_layout::start_va)
                + k.read<uint32_t>(source + mdl_layout::byte_offset);

            const auto length = c.arg(3)
                ? static_cast<uint32_t>(c.arg(3))
                : static_cast<uint32_t>(source_start + k.read<uint32_t>(source + mdl_layout::byte_count) - address);

            constexpr uint16_t mdl_partial = 0x10;

            k.write<uint64_t>(target + mdl_layout::start_va, address & ~uint64_t{0xFFF});
            k.write<uint32_t>(target + mdl_layout::byte_offset, static_cast<uint32_t>(address & 0xFFF));
            k.write<uint32_t>(target + mdl_layout::byte_count, length);
            k.write<uint64_t>(target + mdl_layout::process, k.read<uint64_t>(source + mdl_layout::process));

            k.write<uint64_t>(
                target + mdl_layout::mapped_system_va,
                k.read<uint64_t>(source + mdl_layout::mapped_system_va) + (address - source_start)
            );

            k.write<uint16_t>(
                target + mdl_layout::mdl_flags,
                static_cast<uint16_t>(k.read<uint16_t>(source + mdl_layout::mdl_flags) | mdl_partial)
            );

            return 0;
        }

        uint64_t mm_size_of_mdl(api_call& c)
        {
            const auto pages = ((c.arg(0) & 0xFFF) + c.arg(1) + 0xFFF) >> 12;
            return mdl_layout::header_size + pages * 8;
        }

        uint64_t mm_is_verifier_enabled(api_call& c)
        {
            // Driver Verifier is off.
            write_out<uint32_t>(c, c.arg(0), 0);
            return status(status_not_supported);
        }

        // KeSynchronizeExecution(Interrupt, SynchronizeRoutine, SynchronizeContext): the routine runs at the level the
        // interrupt's own routine runs at (KINTERRUPT.SynchronizeIrql), if the interrupt has one.
        uint64_t ke_synchronize_execution(api_call& c)
        {
            constexpr uint64_t synchronize_irql = 0x5D;
            const auto level = c.arg(0) ? c.kernel.read<uint8_t>(c.arg(0) + synchronize_irql) : 0;

            return call_at_level(c, c.arg(1), {c.arg(2)}, level ? level : c.cpu.reg(x86_register::cr8));
        }

        uint64_t ke_acquire_interrupt_spin_lock(api_call& c)
        {
            return c.cpu.reg(x86_register::cr8) & 0xF;
        }

        uint64_t return_cache_line(api_call&)
        {
            return 64;
        }

        uint64_t return_invalid_device_request(api_call&)
        {
            return status(status_invalid_device_request);
        }

        uint64_t return_name_not_found(api_call&)
        {
            return status(status_object_name_not_found);
        }

        uint64_t po_set_power_state(api_call& c)
        {
            return c.arg(2);
        }

        uint64_t se_capture_security_descriptor(api_call& c)
        {
            // A descriptor that comes from the kernel itself is used where it is.
            write_out<uint64_t>(c, c.arg(4), c.arg(0));
            return status(status_success);
        }

        // --- the platform's security (platform_security.hpp) --------------------------------------------------------

        // ExGetFirmwareEnvironmentVariable: (VariableName, VendorGuid, Value, ValueLength, Attributes)
        uint64_t ex_get_firmware_environment_variable(api_call& c)
        {
            constexpr auto variable_not_found = static_cast<ntstatus>(0xC0000100);
            auto& k = c.kernel;

            if (!c.arg(0) || !c.arg(1) || !c.arg(3))
            {
                return status(status_invalid_parameter);
            }

            std::array<uint8_t, 16> vendor{};
            c.win_emu.memory.read_memory(c.arg(1), vendor.data(), vendor.size());

            const auto variable = platform_security::get_firmware_variable(
                c.win_emu.has_secure_platform(), k.read_unicode_string(c.arg(0)), vendor
            );

            if (!variable)
            {
                return status(variable_not_found);
            }

            const auto available = k.read<uint32_t>(c.arg(3));

            k.write<uint32_t>(c.arg(3), static_cast<uint32_t>(variable->data.size()));
            write_out<uint32_t>(c, c.arg(4), variable->attributes);

            if (available < variable->data.size() || !c.arg(2))
            {
                return status(status_buffer_too_small);
            }

            c.win_emu.memory.write_memory(c.arg(2), variable->data.data(), variable->data.size());

            return status(status_success);
        }

        // tbs.sys, the kernel's interface to the TPM. Its results are the TPM base services' own.
        constexpr uint64_t tbs_bad_parameter = 0x80284002;
        constexpr uint64_t tbs_insufficient_buffer = 0x80284005;
        constexpr uint64_t tbs_tpm_not_found = 0x8028400F;

        // Tbsi_Context_Create: (ContextParams, Context)
        uint64_t tbsi_context_create(api_call& c)
        {
            if (!c.win_emu.has_secure_platform())
            {
                return tbs_tpm_not_found;
            }

            if (!c.arg(0) || !c.arg(1))
            {
                return tbs_bad_parameter;
            }

            write_out<uint64_t>(c, c.arg(1), c.kernel.allocate(0x20));

            return 0;
        }

        uint64_t tbsip_context_close(api_call& c)
        {
            c.kernel.free(c.arg(0));
            return 0;
        }

        // Tbsi_GetDeviceInfo: (Size, Info)
        uint64_t tbsi_get_device_info(api_call& c)
        {
            if (!c.win_emu.has_secure_platform())
            {
                return tbs_tpm_not_found;
            }

            const platform_security::tpm_device_info info{};

            if (c.arg(0) < sizeof(info) || !c.arg(1))
            {
                return tbs_bad_parameter;
            }

            c.kernel.write(c.arg(1), info);

            return 0;
        }

        // Tbsip_Submit_Command: (Context, Locality, Priority, Command, CommandSize, Result, ResultSize)
        uint64_t tbsip_submit_command(api_call& c)
        {
            constexpr uint32_t largest_command = 4096;
            const auto size = static_cast<uint32_t>(c.arg(4));

            if (!c.win_emu.has_secure_platform())
            {
                return tbs_tpm_not_found;
            }

            if (!c.arg(3) || !size || size > largest_command || !c.arg(5) || !c.arg(6))
            {
                return tbs_bad_parameter;
            }

            std::vector<uint8_t> command(size);
            c.win_emu.memory.read_memory(c.arg(3), command.data(), command.size());

            const auto response = platform_security::execute_tpm_command(c.win_emu.machine_seed(), command);

            const auto available = c.kernel.read<uint32_t>(c.arg(6));

            c.kernel.write<uint32_t>(c.arg(6), static_cast<uint32_t>(response.size()));

            if (available < response.size())
            {
                return tbs_insufficient_buffer;
            }

            c.win_emu.memory.write_memory(c.arg(5), response.data(), response.size());

            return 0;
        }

        // --- WDFLDR.SYS -------------------------------------------------------------------------------------------
        // The loader of the Windows Driver Frameworks stands between a driver and the framework library. The library
        // is not emulated: it is the Wdf01000.sys of the emulation root, loaded and run as the driver it is. It
        // registers with the loader when it starts, and a driver that binds is handed on to it.

        uint64_t wdf_register_library(api_call& c)
        {
            auto& k = c.kernel;
            const auto library = c.arg(0);

            k.framework_library = library;

            k.log().info(
                "The driver frameworks library registered: version %u.%u.%u\n",
                k.read<uint32_t>(library + wdf_library_info_layout::version_major),
                k.read<uint32_t>(library + wdf_library_info_layout::version_minor),
                k.read<uint32_t>(library + wdf_library_info_layout::version_build)
            );

            return status(status_success);
        }

        uint64_t wdf_version_bind(api_call& c)
        {
            auto& k = c.kernel;
            const auto registry_path = c.arg(1);
            const auto bind_info = c.arg(2);
            const auto globals = c.arg(3);
            const auto library = k.framework_library;

            if (!library)
            {
                k.log().warn("A driver binds to the Windows Driver Frameworks, which are not loaded\n");
                return status(status_object_name_not_found);
            }

            // A driver built for a newer framework than the one there is does not bind.
            const auto major = k.read<uint32_t>(bind_info + wdf_bind_info_layout::version_major);
            const auto minor = k.read<uint32_t>(bind_info + wdf_bind_info_layout::version_minor);

            if (major != k.read<uint32_t>(library + wdf_library_info_layout::version_major)
                || minor > k.read<uint32_t>(library + wdf_library_info_layout::version_minor))
            {
                k.log().warn(
                    "A driver asks for version %u.%u of the driver frameworks, which the library is not\n", major, minor
                );

                return status(status_object_type_mismatch);
            }

            // The library is told who binds: the context it is handed points to the driver's registry path.
            const auto client_info = k.allocate(wdf_client_info_layout::size);
            const auto context = k.allocate(8);

            k.write<uint32_t>(
                client_info + wdf_client_info_layout::size_field, static_cast<uint32_t>(wdf_client_info_layout::size)
            );

            k.write<uint64_t>(client_info + wdf_client_info_layout::registry_path, registry_path);
            k.write<uint64_t>(context, client_info);

            if (!k.read<uint64_t>(bind_info + wdf_bind_info_layout::module))
            {
                k.write<uint64_t>(bind_info + wdf_bind_info_layout::module, k.allocate(0x80));
            }

            const auto resume_address = c.return_address();
            const auto register_client = k.read<uint64_t>(library + wdf_library_info_layout::register_client);

            const auto bind =
                [&k, register_client, bind_info, globals, context, client_info, resume_address, major, minor](
                    vcpu_context& vcpu
                ) {
                    const std::array arguments{bind_info, globals, context};

                    k.call(
                        vcpu,
                        register_client,
                        arguments,
                        resume_address,
                        [&k, context, client_info, major, minor](vcpu_context& current, const uint64_t result) {
                            k.free(context);
                            k.free(client_info);

                            k.log().info(
                                "A driver bound to the driver frameworks %u.%u: 0x%08X\n",
                                major,
                                minor,
                                static_cast<uint32_t>(result)
                            );

                            current.x64_cpu().reg(
                                x86_register::rax, static_cast<uint64_t>(static_cast<uint32_t>(result))
                            );
                        },
                        true
                    );
                };

            c.deferred = true;

            if (k.framework_commissioned)
            {
                bind(c.vcpu);
                return 0;
            }

            // The first driver that binds has the library get ready.
            k.framework_commissioned = true;

            k.call(
                c.vcpu,
                k.read<uint64_t>(library + wdf_library_info_layout::commission),
                {},
                resume_address,
                [&k, bind, context, client_info](vcpu_context& current, const uint64_t result) {
                    if (!nt_success(static_cast<ntstatus>(result)))
                    {
                        k.log().warn(
                            "The driver frameworks library did not get ready: 0x%08X\n", static_cast<uint32_t>(result)
                        );

                        k.framework_commissioned = false;
                        k.free(context);
                        k.free(client_info);

                        current.x64_cpu().reg(x86_register::rax, static_cast<uint64_t>(static_cast<uint32_t>(result)));

                        return;
                    }

                    bind(current);
                },
                true
            );

            return 0;
        }

        uint64_t wdf_version_unbind(api_call& c)
        {
            auto& k = c.kernel;

            if (!k.framework_library)
            {
                return status(status_success);
            }

            return call_and_return(
                c,
                k.read<uint64_t>(k.framework_library + wdf_library_info_layout::unregister_client),
                {c.arg(1), c.arg(2)}
            );
        }

        uint64_t wdf_diagnostics_value(api_call& c)
        {
            // The values under Control\Wdf\Kmdf\Diagnostics, of which there are none.
            write_out<uint32_t>(c, c.arg(1), 0);
            return status(status_object_name_not_found);
        }
    }

    void fire_due_timers(driver_manager::impl& k)
    {
        if (k.timers.empty())
        {
            return;
        }

        const auto now = k.read<uint64_t>(kuser_shared_data + 0x8);
        std::vector<std::pair<uint64_t, uint64_t>> due_dpcs{};

        for (auto entry = k.timers.begin(); entry != k.timers.end();)
        {
            auto& [timer, state] = *entry;

            if (state.due > now)
            {
                ++entry;
                continue;
            }

            k.write<int32_t>(timer + dispatcher_header_layout::signal_state, 1);

            if (state.dpc)
            {
                due_dpcs.emplace_back(state.dpc, state.due);
            }

            if (state.period)
            {
                state.due = now + state.period;
                ++entry;
            }
            else
            {
                entry = k.timers.erase(entry);
            }
        }

        // The DPC of a timer is told the interrupt time it was due at.
        for (const auto& [dpc, due] : due_dpcs)
        {
            queue_dpc(k, dpc, due & 0xFFFFFFFF, due >> 32);
        }
    }

    const std::vector<api_definition>& api_definitions()
    {
        const auto nt = [](const std::string_view name, const api_function function) {
            return api_definition{.module = "ntoskrnl.exe", .name = name, .function = function};
        };

        const auto nt_internal = [](const std::string_view name, const api_function function) {
            return api_definition{.module = "ntoskrnl.exe", .name = name, .function = function, .internal = true};
        };

        const auto hal = [](const std::string_view name, const api_function function) {
            return api_definition{.module = "hal.dll", .name = name, .function = function};
        };

        const auto win32k_base = [](const std::string_view name, const api_function function) {
            return api_definition{.module = "win32kbase.sys", .name = name, .function = function};
        };

        const auto wdf = [](const std::string_view name, const api_function function) {
            return api_definition{.module = "WDFLDR.SYS", .name = name, .function = function};
        };

        // The trace recorder keeps a driver's trace messages in memory. Nothing reads them here.
        const auto recorder = [](const std::string_view name) {
            return api_definition{.module = "WppRecorder.sys", .name = name, .function = return_zero};
        };

        const auto tbs = [](const std::string_view name, const api_function function) {
            return api_definition{.module = "tbs.sys", .name = name, .function = function};
        };

        static const std::vector<api_definition> own_definitions{
            tbs("Tbsi_Context_Create", tbsi_context_create),
            tbs("Tbsip_Context_Close", tbsip_context_close),
            tbs("Tbsi_GetDeviceInfo", tbsi_get_device_info),
            tbs("Tbsip_Submit_Command", tbsip_submit_command),

            wdf("WdfRegisterLibrary", wdf_register_library),
            wdf("WdfVersionBind", wdf_version_bind),
            wdf("WdfVersionUnbind", wdf_version_unbind),
            wdf("WdfVersionBindClass", return_not_supported),
            wdf("WdfVersionUnbindClass", return_zero),
            wdf("WdfRegisterClassLibrary", return_not_supported),
            wdf("WdfLdrQueryInterface", return_not_supported),
            wdf("WdfLdrDiagnosticsValueByNameAsULONG", wdf_diagnostics_value),

            recorder("WppAutoLogStart"),
            recorder("WppAutoLogStop"),
            recorder("WppAutoLogTrace"),
            recorder("imp_WppRecorderConfigure"),
            recorder("imp_WppRecorderDumpLiveDriverData"),
            recorder("imp_WppRecorderGetCounterHandle"),
            recorder("imp_WppRecorderGetTriageInfo"),
            recorder("imp_WppRecorderIsDefaultLogAvailable"),
            recorder("imp_WppRecorderLinkCounters"),
            recorder("imp_WppRecorderLogCreate"),
            recorder("imp_WppRecorderLogDelete"),
            recorder("imp_WppRecorderLogDumpLiveData"),
            recorder("imp_WppRecorderLogGetDefault"),
            recorder("imp_WppRecorderLogSetIdentifier"),
            recorder("imp_WppRecorderReplay"),

            nt("ExAllocateFromNPagedLookasideList", ex_allocate_from_lookaside_list),
            nt("ExAllocateFromPagedLookasideList", ex_allocate_from_lookaside_list),
            nt("ExFreeToNPagedLookasideList", ex_free_to_lookaside_list),
            nt("ExFreeToPagedLookasideList", ex_free_to_lookaside_list),
            nt("IoAllocateDriverObjectExtension", io_allocate_driver_object_extension),
            nt("IoGetDriverObjectExtension", io_get_driver_object_extension),
            nt("ExAllocateTimer", ex_allocate_timer),
            nt("ExSetTimer", ex_set_timer),
            nt("ExCancelTimer", return_zero),
            nt("ExDeleteTimer", ex_delete_timer),
            nt("ExCreateCallback", ex_create_callback),
            nt("ExRegisterCallback", allocate_registration),
            nt("ExUnregisterCallback", free_registration),
            nt("ExSubscribeWnfStateChange", ex_subscribe_wnf_state_change),
            nt("ExUnsubscribeWnfStateChange", free_registration),
            nt("ExQueryWnfStateData", return_not_found),
            nt("IoRegisterPlugPlayNotification", io_register_plug_play_notification),
            nt("IoUnregisterPlugPlayNotificationEx", free_registration),
            nt("IoQueryFullDriverPath", io_query_full_driver_path),
            nt("IoBuildPartialMdl", io_build_partial_mdl),
            nt("MmSizeOfMdl", mm_size_of_mdl),
            nt("MmIsVerifierEnabled", mm_is_verifier_enabled),
            nt("KeSynchronizeExecution", ke_synchronize_execution),
            nt("KeAcquireInterruptSpinLock", ke_acquire_interrupt_spin_lock),
            nt("KeReleaseInterruptSpinLock", return_zero),
            nt("KeFlushQueuedDpcs", return_zero),
            // The emulator has no caches of its own to invalidate, and KeInvalidateRangeAllCaches is void.
            nt("KeInvalidateAllCaches", return_one),
            nt("KeInvalidateRangeAllCaches", return_zero),
            nt("KeGetRecommendedSharedDataAlignment", return_cache_line),
            nt("KeRegisterBugCheckReasonCallback", return_one),
            nt("KeDeregisterBugCheckReasonCallback", return_one),
            nt("SeCaptureSecurityDescriptor", se_capture_security_descriptor),
            nt("_purecall", return_zero),
            // Tracing and error reporting, which nothing collects.
            nt("EtwActivityIdControl", return_success),
            nt("IoGetActivityIdIrp", return_not_found),
            nt("IoSetActivityIdIrp", return_success),
            nt("WmiTraceMessageVa", return_success),
            nt("WmiQueryTraceInformation", return_not_supported),
            nt("VfQueryDispatchTable", return_not_supported),
            nt("DbgkWerCaptureLiveKernelDump", return_not_supported),
            nt("IoWMIWriteEvent", return_not_supported),
            nt("IoWMIDeviceObjectToProviderId", return_zero),
            // Plug and play: the devices of drivers here have no device node.
            nt("IoGetDeviceProperty", io_get_device_property),
            nt("IoGetDevicePropertyData", io_get_device_property_data),
            nt("IoSetDevicePropertyData", io_set_device_property_data),
            nt("IoOpenDeviceRegistryKey", io_open_device_registry_key),
            nt("IoOpenDriverRegistryKey", return_name_not_found),
            nt("IoRegisterDeviceInterface", io_register_device_interface),
            nt("IoSetDeviceInterfaceState", io_set_device_interface_state),
            nt_internal("IopPnPDispatch", iop_pnp_dispatch),
            nt("ExGetFirmwareEnvironmentVariable", ex_get_firmware_environment_variable),
            // The driver asks for a device of the root bus. Every driver that takes devices is handed one.
            nt("IoReportRootDevice", return_success),
            nt("RtlFreeUnicodeString", rtl_free_unicode_string),
            nt("IoInvalidateDeviceRelations", return_zero),
            nt("IoInvalidateDeviceState", return_zero),
            nt("IoRequestDeviceEject", return_zero),
            nt("IoGetDmaAdapter", return_zero),
            nt("IoGetInitiatorProcess", return_zero),
            nt("IoBuildDeviceIoControlRequest", io_build_device_io_control_request),
            nt("IoBuildSynchronousFsdRequest", io_build_synchronous_fsd_request),
            nt("IoBuildAsynchronousFsdRequest", io_build_asynchronous_fsd_request),
            // Power management: the machine is on, and stays so.
            nt("PoCallDriver", iof_call_driver),
            nt("PoStartNextPowerIrp", return_zero),
            nt("PoSetPowerState", po_set_power_state),
            nt("PoRequestPowerIrp", return_not_supported),
            nt("PoGetSystemWake", return_zero),
            nt("PoSetSystemWake", return_zero),
            nt("PoFxRegisterDevice", return_not_supported),
            nt("PoFxUnregisterDevice", return_zero),
            nt("PoFxStartDevicePowerManagement", return_zero),
            nt("PoFxActivateComponent", return_zero),
            nt("PoFxIdleComponent", return_zero),
            nt("PoFxCompleteIdleState", return_zero),
            nt("PoFxCompleteIdleCondition", return_zero),
            nt("PoFxCompleteDevicePowerNotRequired", return_zero),
            nt("PoFxCompleteDirectedPowerDown", return_zero),
            nt("PoFxReportDevicePoweredOn", return_zero),
            nt("PoFxSetDeviceIdleTimeout", return_zero),

            nt("ExAllocatePool", ex_allocate_pool_with_tag),
            nt("ExAllocatePoolWithTag", ex_allocate_pool_with_tag),
            nt("ExAllocatePoolWithQuotaTag", ex_allocate_pool_with_tag),
            nt("ExAllocatePoolWithTagPriority", ex_allocate_pool_with_tag),
            nt("ExAllocatePool2", ex_allocate_pool2),
            nt("ExAllocatePool3", ex_allocate_pool2),
            nt("ExFreePool", ex_free_pool),
            nt("ExFreePoolWithTag", ex_free_pool),
            nt("ExFreePool2", ex_free_pool),
            nt("MmAllocateContiguousMemory", mm_allocate_contiguous_memory),
            nt("MmAllocateContiguousMemorySpecifyCache", mm_allocate_contiguous_memory_specify_cache),
            nt("MmAllocateContiguousMemorySpecifyCacheNode", mm_allocate_contiguous_memory_specify_cache),
            nt("MmAllocateContiguousNodeMemory", mm_allocate_contiguous_memory_specify_cache),
            nt("MmAllocateNonCachedMemory", mm_allocate_non_cached_memory),
            nt("MmFreeContiguousMemory", mm_free_contiguous_memory),
            nt("MmFreeContiguousMemorySpecifyCache", mm_free_contiguous_memory),
            nt("MmFreeNonCachedMemory", mm_free_contiguous_memory),

            nt("IoCreateDevice", io_create_device),
            nt("IoCreateDeviceSecure", io_create_device_secure),
            nt("IoDeleteDevice", io_delete_device),
            nt("IoCreateSymbolicLink", io_create_symbolic_link),
            nt("IoCreateUnprotectedSymbolicLink", io_create_symbolic_link),
            nt("IoDeleteSymbolicLink", io_delete_symbolic_link),
            nt("IoGetDeviceObjectPointer", io_get_device_object_pointer),
            nt("IoAttachDeviceToDeviceStack", io_attach_device_to_device_stack),
            nt("IoAttachDeviceToDeviceStackSafe", io_attach_device_to_device_stack_safe),
            nt("IoDetachDevice", io_detach_device),
            nt("IoGetAttachedDevice", io_get_attached_device),
            nt("IoGetAttachedDeviceReference", io_get_attached_device),
            nt("IoQueryFileInformation", io_query_file_information),
            nt("MmCreateSection", mm_create_section),
            nt("ExfUnblockPushLock", return_zero),
            nt("MmMapViewInSystemSpace", mm_map_view_in_system_space),
            nt("MmMapViewInSystemSpaceEx", mm_map_view_in_system_space_ex),
            nt("MmMapViewInSessionSpace", mm_map_view_in_system_space),
            nt("MmMapViewInSessionSpaceEx", mm_map_view_in_system_space_ex),
            nt("MmUnmapViewInSystemSpace", mm_unmap_view_in_system_space),
            nt("MmUnmapViewInSessionSpace", mm_unmap_view_in_system_space),
            nt("MmMapViewOfSection", mm_map_view_of_section),
            nt("IoIsWdmVersionAvailable", return_one),
            nt("IoRegisterShutdownNotification", return_success),
            nt("IoRegisterLastChanceShutdownNotification", return_success),
            nt("IoUnregisterShutdownNotification", return_zero),
            nt("IoRegisterDriverReinitialization", return_zero),
            nt("IoRegisterBootDriverReinitialization", return_zero),
            nt("IoWMIRegistrationControl", return_success),
            nt("IoAllocateErrorLogEntry", return_zero),
            nt("IoWriteErrorLogEntry", return_zero),
            nt("IoInitializeRemoveLockEx", return_zero),
            nt("IoAcquireRemoveLockEx", return_success),
            nt("IoReleaseRemoveLockEx", return_zero),
            nt("IoReleaseRemoveLockAndWaitEx", return_zero),

            nt("IofCallDriver", iof_call_driver),
            nt("IoCallDriver", iof_call_driver),
            nt("IofCompleteRequest", iof_complete_request),
            nt("IoCompleteRequest", iof_complete_request),
            nt_internal("IopInvalidDeviceRequest", iop_invalid_device_request),
            nt("IoAllocateIrp", io_allocate_irp),
            nt("IoFreeIrp", io_free_irp),
            nt("IoInitializeIrp", io_initialize_irp),
            nt("IoReuseIrp", io_reuse_irp),
            nt("IoCancelIrp", io_cancel_irp),
            nt("IoSetCompletionRoutineEx", io_set_completion_routine_ex),
            nt("IoStartPacket", io_start_packet),
            nt("IoStartNextPacket", io_start_next_packet),
            nt("IoStartNextPacketByKey", io_start_next_packet),
            nt("IoSetStartIoAttributes", return_zero),
            nt("IoCsqInitialize", io_csq_initialize),
            nt("IoCsqInitializeEx", io_csq_initialize_ex),
            nt("IoCsqInsertIrp", io_csq_insert_irp),
            nt("IoCsqInsertIrpEx", io_csq_insert_irp_ex),
            nt("IoCsqRemoveNextIrp", io_csq_remove_next_irp),
            nt("IoCsqRemoveIrp", io_csq_remove_irp),
            nt_internal(csq_cancel_routine, iop_csq_cancel_routine),
            nt("IoAcquireCancelSpinLock", io_acquire_cancel_spin_lock),
            nt("IoReleaseCancelSpinLock", io_release_cancel_spin_lock),
            nt("IoGetRequestorSessionId", io_get_requestor_session_id),
            nt("KeInsertDeviceQueue", return_zero),
            nt("KeRemoveDeviceQueue", return_zero),
            nt("KeRemoveEntryDeviceQueue", return_zero),
            nt("IoAllocateMdl", io_allocate_mdl),
            nt("IoFreeMdl", ex_free_pool),
            nt("MmProbeAndLockPages", mm_probe_and_lock_pages),
            nt("MmUnlockPages", mm_unlock_pages),
            nt("MmMapLockedPages", mm_map_locked_pages),
            nt("MmMapLockedPagesSpecifyCache", mm_map_locked_pages),
            nt("MmMapLockedPagesWithReservedMapping", mm_map_locked_pages),
            nt("MmUnmapLockedPages", mm_unmap_locked_pages),
            nt("MmAllocatePagesForMdl", mm_allocate_pages_for_mdl),
            nt_internal("MmAllocateIndependentPages", mm_allocate_independent_pages),
            nt_internal("MmFreeIndependentPages", mm_free_independent_pages),
            nt_internal("MmSetPageProtection", mm_set_page_protection),
            nt("MmAllocatePagesForMdlEx", mm_allocate_pages_for_mdl),
            nt("MmFreePagesFromMdl", mm_free_pages_from_mdl),
            nt("MmProtectMdlSystemAddress", mm_protect_mdl_system_address),
            nt("MmBuildMdlForNonPagedPool", mm_build_mdl_for_non_paged_pool),
            nt("MmIsAddressValid", mm_is_address_valid),
            nt("MmGetPhysicalAddress", mm_get_physical_address),
            nt("MmGetVirtualForPhysical", mm_get_virtual_for_physical),
            nt("MmGetPhysicalMemoryRanges", mm_get_physical_memory_ranges),
            nt("MmGetPhysicalMemoryRangesEx", mm_get_physical_memory_ranges),
            nt("MmGetPhysicalMemoryRangesEx2", mm_get_physical_memory_ranges),
            nt("MmCopyMemory", mm_copy_memory),
            nt("MmCopyVirtualMemory", mm_copy_virtual_memory),
            nt("MmGetSystemRoutineAddress", mm_get_system_routine_address),
            nt("RtlFindExportedRoutineByName", rtl_find_exported_routine_by_name),
            win32k_base("NtUserGetAsyncKeyState", nt_user_get_async_key_state),
            nt("MmMapIoSpace", mm_map_io_space),
            nt("MmMapIoSpaceEx", mm_map_io_space),
            nt("MmUnmapIoSpace", mm_unmap_io_space),
            nt("MmIsDriverVerifying", return_zero),
            nt("MmIsDriverVerifyingByAddress", return_zero),
            nt("MmPageEntireDriver", mm_page_entire_driver),
            nt("RtlPcToFileHeader", rtl_pc_to_file_header),
            nt("MmResetDriverPaging", return_zero),
            nt("MmLockPagableDataSection", mm_lock_pagable_data_section),
            nt("MmLockPagableSectionByHandle", return_zero),
            nt("MmUnlockPagableImageSection", return_zero),
            nt("MmSecureVirtualMemory", return_one),
            nt("MmUnsecureVirtualMemory", return_zero),
            nt("ProbeForRead", return_zero),
            nt("ProbeForWrite", return_zero),

            nt("IoAllocateWorkItem", io_allocate_work_item),
            nt("IoInitializeWorkItem", io_initialize_work_item),
            nt("IoUninitializeWorkItem", return_zero),
            nt("IoSizeofWorkItem", io_sizeof_work_item),
            nt("IoCreateFile", io_create_file),
            nt("IoCreateFileEx", io_create_file),
            nt("IoCreateFileSpecifyDeviceObjectHint", io_create_file),
            nt("KeSetActualBasePriorityThread", ke_set_actual_base_priority_thread),
            nt("KeSetBasePriorityThread", ke_set_base_priority_thread),
            nt("KeSetPriorityThread", ke_set_priority_thread),
            nt("KeQueryPriorityThread", ke_query_priority_thread),
            nt("SeRegisterImageVerificationCallback", se_register_image_verification_callback),
            nt("SeUnregisterImageVerificationCallback", free_registration),
            nt("IoFreeWorkItem", ex_free_pool),
            nt("IoQueueWorkItem", io_queue_work_item),
            nt("IoQueueWorkItemEx", io_queue_work_item_ex),
            nt("ExQueueWorkItem", ex_queue_work_item),
            nt("KeInitializeDpc", ke_initialize_dpc),
            nt("KeInitializeThreadedDpc", ke_initialize_dpc),
            nt("KeInsertQueueDpc", ke_insert_queue_dpc),
            nt("KeRemoveQueueDpc", return_zero),
            nt("KeSetImportanceDpc", return_zero),
            nt("KeSetTargetProcessorDpc", return_zero),
            nt("KeSetTargetProcessorDpcEx", return_success),
            nt("KeInitializeTimer", ke_initialize_timer),
            nt("KeInitializeTimerEx", ke_initialize_timer_ex),
            nt("KeSetTimer", ke_set_timer),
            nt("KeSetTimerEx", ke_set_timer_ex),
            nt("KeSetCoalescableTimer", ke_set_coalescable_timer),
            nt("KeCancelTimer", ke_cancel_timer),
            nt("KeReadStateTimer", ke_read_state),

            nt("PsGetCurrentProcessId", current_process_id),
            nt("PsGetCurrentThreadProcessId", current_process_id),
            nt("PsGetCurrentThreadProcess", current_thread_field<ethread_layout::process>),
            nt("PsGetCurrentThreadId", current_thread_id),
            nt("PsGetCurrentProcess", current_process),
            nt("IoGetCurrentProcess", current_process),
            nt("PsGetCurrentThread", current_thread),
            nt("KeGetCurrentThread", current_thread),
            nt("PsGetProcessId", object_field<eprocess_layout::unique_process_id>),
            nt("PsGetProcessInheritedFromUniqueProcessId",
               object_field<eprocess_layout::inherited_from_unique_process_id>),
            nt("PsGetProcessSectionBaseAddress", object_field<eprocess_layout::section_base_address>),
            nt("PsGetProcessDebugPort", object_field<eprocess_layout::debug_port>),
            nt("PsGetThreadId", object_field<ethread_layout::unique_thread>),
            nt("PsGetThreadProcessId", object_field<ethread_layout::unique_process>),
            nt("PsGetThreadProcess", object_field<ethread_layout::process>),
            nt("PsGetThreadTeb", object_field<ethread_layout::teb>),
            nt("PsGetThreadCreateTime", object_field<ethread_layout::create_time>),
            nt("PsGetCurrentThreadTeb", current_thread_field<ethread_layout::teb>),
            nt("PsGetCurrentThreadStackBase", current_thread_field<ethread_layout::stack_base>),
            nt("PsGetCurrentThreadStackLimit", current_thread_field<ethread_layout::stack_limit>),
            nt("IoThreadToProcess", object_field<ethread_layout::process>),
            nt("IoGetRequestorProcess", current_process),
            nt("IoGetRequestorProcessId", current_process_id),
            nt("IoIs32bitProcess", return_zero),
            nt("PsGetProcessImageFileName", process_image_file_name),
            nt("PsGetProcessPeb", object_field<eprocess_layout::peb>),
            nt("PsGetProcessWow64Process", object_field<eprocess_layout::wow64_process>),
            nt("PsIsProtectedProcess", is_protected_process),
            nt("PsIsProtectedProcessLight", return_zero),
            nt("PsIsSystemThread", is_system_thread),
            nt("PsIsThreadTerminating", is_thread_terminating),
            nt("PsIsSystemProcess", is_system_process),
            nt("PsGetCurrentProcessSessionId", return_session_id),
            nt("PsGetProcessSessionId", return_session_id),
            nt("PsGetProcessExitStatus", process_exit_status),
            nt("PsGetProcessExitProcessCalled", process_exit_called),
            nt("PsGetProcessCreateTimeQuadPart", object_field<eprocess_layout::create_time>),
            nt("PsLookupProcessByProcessId", ps_lookup_process_by_process_id),
            nt("PsLookupThreadByThreadId", ps_lookup_thread_by_thread_id),
            nt("PsLookupProcessThreadByCid", ps_lookup_process_thread_by_cid),
            nt("PsGetVersion", ps_get_version),
            nt("PsCreateSystemThread", ps_create_system_thread),
            nt("PsTerminateSystemThread", ps_terminate_system_thread),
            nt("PsSetCreateProcessNotifyRoutine", ps_set_create_process_notify_routine),
            nt("PsSetCreateProcessNotifyRoutineEx", ps_set_create_process_notify_routine_ex),
            nt("PsSetCreateProcessNotifyRoutineEx2", ps_set_create_process_notify_routine_ex2),
            nt("PsSetCreateThreadNotifyRoutine", ps_set_create_thread_notify_routine),
            nt("PsSetCreateThreadNotifyRoutineEx", ps_set_create_thread_notify_routine_ex),
            nt("PsRemoveCreateThreadNotifyRoutine", ps_remove_create_thread_notify_routine),
            nt("PsSetLoadImageNotifyRoutine", ps_set_load_image_notify_routine),
            nt("PsSetLoadImageNotifyRoutineEx", ps_set_load_image_notify_routine),
            nt("PsRemoveLoadImageNotifyRoutine", ps_remove_load_image_notify_routine),
            nt("ObRegisterCallbacks", ob_register_callbacks),
            nt("ObUnRegisterCallbacks", ob_unregister_callbacks),
            nt("ObGetFilterVersion", return_filter_version),
            nt("CmRegisterCallback", cm_register_callback),
            nt("CmRegisterCallbackEx", cm_register_callback_ex),
            nt("CmUnRegisterCallback", cm_unregister_callback),
            nt("CmGetCallbackVersion", cm_get_callback_version),
            nt("CmCallbackGetKeyObjectID", cm_callback_get_key_object_id),
            nt("CmCallbackGetKeyObjectIDEx", cm_callback_get_key_object_id),
            nt("CmCallbackReleaseKeyObjectIDEx", return_zero),
            nt("KeStackAttachProcess", ke_stack_attach_process),
            nt("KeUnstackDetachProcess", ke_unstack_detach_process),
            nt("KeAttachProcess", ke_attach_process),
            nt("KeDetachProcess", ke_detach_process),
            nt("KeIsAttachedProcess", ke_is_attached_process),

            nt("ObReferenceObjectByHandle", ob_reference_object_by_handle),
            nt("ObReferenceObjectByHandleWithTag", ob_reference_object_by_handle_with_tag),
            nt("ObReferenceObjectSafe", return_one),
            nt("ObOpenObjectByPointer", ob_open_object_by_pointer),
            nt("ObMakeTemporaryObject", return_zero),
            nt("ObSetSecurityObjectByPointer", return_success),

            // Feature staging (WIL): no feature has a configuration, and usage reports go nowhere.
            nt("RtlQueryFeatureConfiguration", return_not_found),
            nt("RtlQueryFeatureConfigurationChangeStamp", return_zero),
            nt("RtlRegisterFeatureConfigurationChangeNotification",
               rtl_register_feature_configuration_change_notification),
            nt("RtlUnregisterFeatureConfigurationChangeNotification", return_success),
            nt("RtlRegisterFeatureUsageProvider", return_success),
            nt("RtlUnregisterFeatureUsageProvider", return_success),
            nt("RtlArmFeatureUsageProviderFlushNotification", return_success),
            nt("RtlRecordFeatureUsage", return_success),
            nt("RtlNotifyFeatureUsage", return_success),

            nt("KeInitializeEvent", ke_initialize_event),
            nt("KeSetEvent", ke_set_event),
            nt("KeResetEvent", ke_reset_event),
            nt("KeClearEvent", ke_clear_event),
            nt("KePulseEvent", ke_reset_event),
            nt("KeReadStateEvent", ke_read_state),
            nt("IoCreateSynchronizationEvent", io_create_synchronization_event),
            nt("IoCreateNotificationEvent", io_create_notification_event),
            nt("KeInitializeMutex", ke_initialize_mutex),
            nt("KeInitializeMutant", ke_initialize_mutant),
            nt("KeReleaseMutant", ke_release_mutex),
            nt("KeReleaseMutex", ke_release_mutex),
            nt("KeInitializeSemaphore", ke_initialize_semaphore),
            nt("KeReleaseSemaphore", ke_release_semaphore),
            nt("KeWaitForSingleObject", ke_wait_for_single_object),
            nt("KeWaitForMutexObject", ke_wait_for_single_object),
            nt("KeWaitForMultipleObjects", ke_wait_for_multiple_objects),
            nt("KeDelayExecutionThread", ke_delay_execution_thread),
            nt("KeInitializeSpinLock",
               [](api_call& c) {
                   c.kernel.write<uint64_t>(c.arg(0), 0);
                   return uint64_t{0};
               }),
            nt("KeAcquireSpinLockRaiseToDpc", ke_raise_irql_to_dpc_level),
            nt("KeReleaseSpinLock",
               [](api_call& c) {
                   c.cpu.reg(x86_register::cr8, c.arg(1) & 0xF);
                   return uint64_t{0};
               }),
            nt("KeAcquireSpinLockAtDpcLevel", return_zero),
            nt("KeReleaseSpinLockFromDpcLevel", return_zero),
            nt("KeTryToAcquireSpinLockAtDpcLevel", return_one),
            nt("KeAcquireInStackQueuedSpinLock", return_zero),
            nt("KeReleaseInStackQueuedSpinLock", return_zero),
            nt("KeAcquireInStackQueuedSpinLockAtDpcLevel", return_zero),
            nt("KeReleaseInStackQueuedSpinLockFromDpcLevel", return_zero),
            nt("ExAcquireSpinLockExclusive", return_zero),
            nt("ExReleaseSpinLockExclusive", return_zero),
            nt("ExAcquireSpinLockShared", return_zero),
            nt("ExReleaseSpinLockShared", return_zero),
            nt("ExAcquireFastMutex", return_zero),
            nt("ExReleaseFastMutex", return_zero),
            nt("ExAcquireFastMutexUnsafe", return_zero),
            nt("ExReleaseFastMutexUnsafe", return_zero),
            nt("ExTryToAcquireFastMutex", return_one),
            nt("KeInitializeGuardedMutex", return_zero),
            nt("KeAcquireGuardedMutex", return_zero),
            nt("KeReleaseGuardedMutex", return_zero),
            nt("KeTryToAcquireGuardedMutex", return_one),
            nt("ExInitializeResourceLite", return_success),
            nt("ExReinitializeResourceLite", return_success),
            nt("ExDeleteResourceLite", return_success),
            nt("ExAcquireResourceExclusiveLite", return_one),
            nt("ExAcquireResourceSharedLite", return_one),
            nt("ExAcquireSharedStarveExclusive", return_one),
            nt("ExAcquireSharedWaitForExclusive", return_one),
            nt("ExReleaseResourceLite", return_zero),
            nt("ExReleaseResourceForThreadLite", return_zero),
            nt("ExIsResourceAcquiredExclusiveLite", return_one),
            nt("ExIsResourceAcquiredSharedLite", return_one),
            nt("ExInitializePushLock", write_zero_pointer),
            nt("ExInitializeRundownProtection", initialize_rundown),
            nt("ExReInitializeRundownProtection", initialize_rundown),
            nt("ExRundownCompleted", complete_rundown),
            nt("ExAcquireRundownProtection", ex_acquire_rundown_protection),
            nt("ExAcquireRundownProtectionEx", ex_acquire_rundown_protection_ex),
            nt("ExReleaseRundownProtection", ex_release_rundown_protection),
            nt("ExReleaseRundownProtectionEx", ex_release_rundown_protection_ex),
            nt("ExWaitForRundownProtectionRelease", ex_wait_for_rundown_protection_release),
            nt("ExAllocateCacheAwareRundownProtection", ex_allocate_cache_aware_rundown_protection),
            nt("ExFreeCacheAwareRundownProtection", ex_free_pool),
            nt("ExSizeOfRundownProtectionCacheAware", ex_size_of_rundown_protection_cache_aware),
            nt("ExInitializeRundownProtectionCacheAware", ex_initialize_rundown_protection_cache_aware),
            nt("ExReInitializeRundownProtectionCacheAware", ex_reinitialize_rundown_protection_cache_aware),
            nt("ExRundownCompletedCacheAware", ex_rundown_completed_cache_aware),
            nt("ExAcquireRundownProtectionCacheAware", ex_acquire_rundown_protection_cache_aware),
            nt("ExAcquireRundownProtectionCacheAwareEx", ex_acquire_rundown_protection_cache_aware_ex),
            nt("ExReleaseRundownProtectionCacheAware", ex_release_rundown_protection_cache_aware),
            nt("ExReleaseRundownProtectionCacheAwareEx", ex_release_rundown_protection_cache_aware_ex),
            nt("ExWaitForRundownProtectionReleaseCacheAware", ex_wait_for_rundown_protection_release_cache_aware),
            nt("ExAcquirePushLockExclusiveEx", return_zero),
            nt("ExReleasePushLockExclusiveEx", return_zero),
            nt("ExAcquirePushLockSharedEx", return_zero),
            nt("ExReleasePushLockSharedEx", return_zero),
            nt("KeEnterCriticalRegion", return_zero),
            nt("KeLeaveCriticalRegion", return_zero),
            nt("KeEnterGuardedRegion", return_zero),
            nt("KeLeaveGuardedRegion", return_zero),
            nt("KeAreApcsDisabled", return_zero),
            nt("KeAreAllApcsDisabled", return_zero),

            nt("KeGetCurrentIrql", ke_get_current_irql),
            nt("KeRaiseIrqlToDpcLevel", ke_raise_irql_to_dpc_level),
            nt("KeRaiseIrqlToSynchLevel", ke_raise_irql_to_synch_level),
            nt("KfRaiseIrql", kf_raise_irql),
            nt("KeLowerIrql", ke_lower_irql),
            nt("KfLowerIrql", ke_lower_irql),
            nt("KeQuerySystemTime", ke_query_system_time),
            nt("KeQuerySystemTimePrecise", ke_query_system_time),
            nt("KeQueryTickCount", ke_query_tick_count),
            nt("KeQueryInterruptTime", ke_query_interrupt_time),
            nt("KeQueryUnbiasedInterruptTime", ke_query_interrupt_time),
            nt("KeQueryInterruptTimePrecise", ke_query_interrupt_time_precise),
            nt("KeQueryPerformanceCounter", ke_query_performance_counter),
            nt("KeQueryTimeIncrement", return_time_increment),
            nt("ExSetTimerResolution", return_time_increment),
            nt("ExSystemTimeToLocalTime", ex_system_time_to_local_time),
            nt("ExLocalTimeToSystemTime", ex_system_time_to_local_time),
            nt("KeStallExecutionProcessor", return_zero),
            nt("KeGetCurrentProcessorNumberEx", ke_get_current_processor_number_ex),
            nt("KeQueryActiveProcessorCount", ke_query_active_processor_count),
            nt("KeQueryActiveProcessorCountEx", processor_count),
            nt("KeQueryPrcbAddress", ke_query_prcb_address),
            nt("KeQueryMaximumProcessorCount", processor_count),
            nt("KeQueryMaximumProcessorCountEx", processor_count),
            nt("KeQueryActiveProcessors", processor_mask),
            nt("KeQueryActiveGroupCount", return_one),
            nt("KeQueryMaximumGroupCount", return_one),
            nt("KeSetSystemAffinityThread", ke_set_system_affinity_thread),
            nt("KeRevertToUserAffinityThread", ke_revert_to_user_affinity_thread),
            nt("KeSetSystemAffinityThreadEx", ke_set_system_affinity_thread_ex),
            nt("KeRevertToUserAffinityThreadEx", ke_revert_to_user_affinity_thread_ex),
            nt("KeSetSystemGroupAffinityThread", ke_set_system_group_affinity_thread),
            nt("KeRevertToUserGroupAffinityThread", ke_revert_to_user_group_affinity_thread),
            nt("KeIpiGenericCall", ke_ipi_generic_call),

            nt("DbgPrint", dbg_print),
            nt("DbgPrintEx", dbg_print_ex),
            nt("vDbgPrintEx", v_dbg_print_ex),
            nt("vDbgPrintExWithPrefix", v_dbg_print_ex_with_prefix),
            nt("KdDisableDebugger", return_success),
            nt("KdEnableDebugger", return_success),
            nt("KdChangeOption", return_debugger_inactive),
            nt("KdSystemDebugControl", return_debugger_inactive),
            nt("KdRefreshDebuggerNotPresent", return_one),
            nt("KeBugCheck", ke_bug_check_ex),
            nt("KeBugCheckEx", ke_bug_check_ex),
            nt("KeCapturePersistentThreadState", ke_capture_persistent_thread_state),
            nt("ExGetPreviousMode", previous_mode),
            nt("KeGetPreviousMode", previous_mode),
            nt("IoGetStackLimits", io_get_stack_limits),
            nt("IoGetRemainingStackSize", io_get_remaining_stack_size),
            nt("SeSinglePrivilegeCheck", return_one),
            nt("SeCaptureSubjectContext", return_zero),
            nt("SeReleaseSubjectContext", return_zero),
            nt("SeLockSubjectContext", return_zero),
            nt("SeUnlockSubjectContext", return_zero),
            nt("SeAccessCheck", se_access_check),
            nt("ExUuidCreate", ex_uuid_create),
            nt("EtwRegister", etw_register),
            nt("EtwUnregister", return_success),
            nt("EtwWrite", return_success),
            nt("EtwWriteEx", return_success),
            nt("EtwWriteTransfer", return_success),
            nt("EtwWriteString", return_success),
            nt("EtwSetInformation", return_success),
            nt("EtwEventEnabled", return_zero),
            nt("EtwProviderEnabled", return_zero),

            nt("ExInitializeNPagedLookasideList", ex_initialize_npaged_lookaside_list),
            nt("ExInitializePagedLookasideList", ex_initialize_paged_lookaside_list),
            nt("ExInitializeLookasideListEx", ex_initialize_lookaside_list_ex),
            nt("ExDeleteNPagedLookasideList", return_zero),
            nt("ExDeletePagedLookasideList", return_zero),
            nt("ExDeleteLookasideListEx", return_zero),

            hal("KeGetCurrentIrql", ke_get_current_irql),
            hal("KfRaiseIrql", kf_raise_irql),
            hal("KfLowerIrql", ke_lower_irql),
            hal("KeRaiseIrqlToDpcLevel", ke_raise_irql_to_dpc_level),
            hal("KeQueryPerformanceCounter", ke_query_performance_counter),
            hal("KeStallExecutionProcessor", return_zero),
            hal("ExAcquireFastMutex", return_zero),
            hal("ExReleaseFastMutex", return_zero),
            hal("ExTryToAcquireFastMutex", return_one),
        };

        static const std::vector<api_definition> definitions = [] {
            auto all = own_definitions;

            for (const auto& more : {
                     crypto_api_definitions(),
                     handle_api_definitions(),
                     code_integrity_api_definitions(),
                     file_api_definitions(),
                 })
            {
                all.insert(all.end(), more.begin(), more.end());
            }

            return all;
        }();

        return definitions;
    }

    const std::vector<data_definition>& data_definitions()
    {
        static const std::vector<data_definition> definitions{
            {.name = "MmUserProbeAddress", .size = 8},
            {.name = "MmSystemRangeStart", .size = 8},
            {.name = "MmHighestUserAddress", .size = 8},
            {.name = "MmBadPointer", .size = 8},
            {.name = "KdDebuggerEnabled", .size = 1},
            {.name = "KdDebuggerNotPresent", .size = 1},
            {.name = "KdEnteredDebugger", .size = 1},
            {.name = "InitSafeBootMode", .size = 4},
            {.name = "NlsMbCodePageTag", .size = 1},
            {.name = "NlsMbOemCodePageTag", .size = 1},
            {.name = "KeNumberProcessors", .size = 1},
            {.name = "KiBugCheckData", .size = 40},
            {.name = "PsInitialSystemProcess", .size = 8},
            {.name = "PsLoadedModuleList", .size = 16},
            {.name = "PsProcessType", .size = 8},
            {.name = "PsThreadType", .size = 8},
            {.name = "PsJobType", .size = 8},
            {.name = "IoFileObjectType", .size = 8},
            {.name = "IoDeviceObjectType", .size = 8},
            {.name = "IoDriverObjectType", .size = 8},
            {.name = "ExEventObjectType", .size = 8},
            {.name = "ExSemaphoreObjectType", .size = 8},
            {.name = "SeTokenObjectType", .size = 8},
            {.name = "CmKeyObjectType", .size = 8},
            {.name = "ExDesktopObjectType", .size = 8},
            {.name = "ExWindowStationObjectType", .size = 8},
            {.name = "IoAdapterObjectType", .size = 8},
            {.name = "SeExports", .size = 8},
            {.name = "FsRtlLegalAnsiCharacterArray", .size = 8},
            {.name = "HalDispatchTable", .size = 0x100},
            {.name = "HalPrivateDispatchTable", .size = 0x600},
            {.name = "PsLoadedModuleResource", .size = 0x68},
            {.name = "NtBuildLab", .size = 0x80},
        };

        return definitions;
    }

    std::optional<std::string_view> ntdll_alias(const std::string_view name)
    {
        static const std::unordered_map<std::string_view, std::string_view> aliases{
            {"ExpInterlockedPopEntrySList", "RtlInterlockedPopEntrySList"},
            {"ExpInterlockedPushEntrySList", "RtlInterlockedPushEntrySList"},
            {"ExpInterlockedFlushSList", "RtlInterlockedFlushSList"},
            {"InterlockedPopEntrySList", "RtlInterlockedPopEntrySList"},
            {"InterlockedPushEntrySList", "RtlInterlockedPushEntrySList"},
            {"ExInterlockedPopEntrySList", "RtlInterlockedPopEntrySList"},
            {"ExInterlockedPushEntrySList", "RtlInterlockedPushEntrySList"},
            {"ExQueryDepthSList", "RtlQueryDepthSList"},
            {"InitializeSListHead", "RtlInitializeSListHead"},
        };

        const auto entry = aliases.find(name);

        if (entry == aliases.end())
        {
            return std::nullopt;
        }

        return entry->second;
    }

    namespace
    {
        template <typename T>
        std::string format_integer(const std::string& format, const T value)
        {
            std::array<char, 128> buffer{};
            std::snprintf(buffer.data(), buffer.size(), format.c_str(), value);

            return buffer.data();
        }

        const char* unsigned_format(const char conversion)
        {
            switch (conversion)
            {
            case 'x':
                return PRIx64;
            case 'X':
                return PRIX64;
            case 'o':
                return PRIo64;
            default:
                return PRIu64;
            }
        }
    }

    // printf for DbgPrint: reads the format and its arguments from guest memory. Supports the kernel's %wZ, %Z, %ws
    // and %S (wide strings) and the I64/I32/I size prefixes besides the usual conversions.
    std::string format_debug_string(
        windows_emulator& win_emu,
        const uint64_t format,
        const std::function<uint64_t(size_t)>& argument
    )
    {
        constexpr size_t max_string = 4096;

        const auto read_ansi = [&](const uint64_t address, const size_t limit) {
            std::string text{};

            for (size_t i = 0; address && i < limit; ++i)
            {
                char character{};

                if (!win_emu.memory.try_read_memory(address + i, &character, 1) || !character)
                {
                    break;
                }

                text.push_back(character);
            }

            return text;
        };

        const auto read_wide = [&](const uint64_t address, const size_t limit) {
            std::u16string text{};

            for (size_t i = 0; address && i < limit; ++i)
            {
                char16_t character{};

                if (!win_emu.memory.try_read_memory(address + i * 2, &character, 2) || !character)
                {
                    break;
                }

                text.push_back(character);
            }

            return u16_to_u8(text);
        };

        const auto read_counted = [&](const uint64_t string, const bool wide) -> std::string {
            uint16_t length{};
            uint64_t buffer{};

            if (!string || !win_emu.memory.try_read_memory(string, &length, 2)
                || !win_emu.memory.try_read_memory(string + 8, &buffer, 8))
            {
                return "(null)";
            }

            return wide ? read_wide(buffer, length / 2) : read_ansi(buffer, length);
        };

        const auto pattern = read_ansi(format, max_string);
        std::string output{};
        size_t next_argument = 0;

        for (size_t i = 0; i < pattern.size(); ++i)
        {
            if (pattern[i] != '%')
            {
                output.push_back(pattern[i]);
                continue;
            }

            if (i + 1 < pattern.size() && pattern[i + 1] == '%')
            {
                output.push_back('%');
                ++i;

                continue;
            }

            std::string spec = "%";

            ++i;

            while (i < pattern.size() && std::string_view{"-+ #0"}.find(pattern[i]) != std::string_view::npos)
            {
                spec.push_back(pattern[i++]);
            }

            if (i < pattern.size() && pattern[i] == '*')
            {
                spec += std::to_string(static_cast<int32_t>(argument(next_argument++)));
                ++i;
            }

            while (i < pattern.size() && std::isdigit(static_cast<unsigned char>(pattern[i])))
            {
                spec.push_back(pattern[i++]);
            }

            if (i < pattern.size() && pattern[i] == '.')
            {
                spec.push_back(pattern[i++]);

                if (i < pattern.size() && pattern[i] == '*')
                {
                    spec += std::to_string(static_cast<int32_t>(argument(next_argument++)));
                    ++i;
                }

                while (i < pattern.size() && std::isdigit(static_cast<unsigned char>(pattern[i])))
                {
                    spec.push_back(pattern[i++]);
                }
            }

            bool wide = false;
            bool is_64 = false;
            bool is_short = false;

            if (pattern.compare(i, 3, "I64") == 0)
            {
                is_64 = true;
                i += 3;
            }
            else if (pattern.compare(i, 3, "I32") == 0)
            {
                i += 3;
            }
            else
            {
                while (i < pattern.size() && std::string_view{"hlLwzjtIq"}.find(pattern[i]) != std::string_view::npos)
                {
                    const auto modifier = pattern[i++];

                    is_64 |= modifier == 'z' || modifier == 'j' || modifier == 't' || modifier == 'I' || modifier == 'q'
                        || (modifier == 'l' && i < pattern.size() && pattern[i] == 'l');

                    wide |= modifier == 'w' || modifier == 'l';
                    is_short |= modifier == 'h';
                }
            }

            if (i >= pattern.size())
            {
                break;
            }

            const auto conversion = pattern[i];

            switch (conversion)
            {
            case 'd':
            case 'i': {
                const auto raw = argument(next_argument++);
                auto value = static_cast<int64_t>(raw);

                if (!is_64)
                {
                    value = is_short ? static_cast<int16_t>(raw) : static_cast<int32_t>(raw);
                }

                output += format_integer(spec + PRId64, value);
                break;
            }

            case 'u':
            case 'x':
            case 'X':
            case 'o': {
                auto value = argument(next_argument++);

                if (!is_64)
                {
                    value &= is_short ? 0xFFFFU : 0xFFFFFFFFU;
                }

                output += format_integer(spec + unsigned_format(conversion), value);
                break;
            }

            case 'p':
                output += format_integer("%016" PRIX64, argument(next_argument++));
                break;

            case 'c':
            case 'C':
                output.push_back(static_cast<char>(argument(next_argument++)));
                break;

            case 's':
                output += wide ? read_wide(argument(next_argument++), max_string)
                               : read_ansi(argument(next_argument++), max_string);

                break;

            case 'S':
                output += read_wide(argument(next_argument++), max_string);
                break;

            case 'Z':
                output += read_counted(argument(next_argument++), wide);
                break;

            default:
                output += spec;
                output.push_back(conversion);
                break;
            }
        }

        return output;
    }

} // namespace sogen::kernel
