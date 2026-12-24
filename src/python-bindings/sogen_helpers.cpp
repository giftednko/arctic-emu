#include "sogen_internal.hpp"
#include <windows_emulator.hpp>
#include <network/static_socket_factory.hpp>

namespace sogen::py
{
    std::string stop_reason_to_string(const stop_reason reason)
    {
        switch (reason)
        {
        case stop_reason::none:
            return "none";
        case stop_reason::unknown_syscall:
            return "unknown_syscall";
        case stop_reason::unimplemented_syscall:
            return "unimplemented_syscall";
        case stop_reason::syscall_exception:
            return "syscall_exception";
        case stop_reason::instruction_limit:
            return "instruction_limit";
        case stop_reason::normal_exit:
            return "normal_exit";
        case stop_reason::signal_termination:
            return "signal_termination";
        case stop_reason::unhandled_memory_violation:
            return "unhandled_memory_violation";
        case stop_reason::explicit_stop:
            return "explicit_stop";
        case stop_reason::backend_error:
            return "backend_error";
        case stop_reason::breakpoint:
            return "breakpoint";
        case stop_reason::watchpoint:
            return "watchpoint";
        case stop_reason::no_runnable_thread:
            return "no_runnable_thread";
        }

        return "unknown";
    }

    api_call_continuation coerce_api_continuation(nb::handle result)
    {
        if (result.is_none())
        {
            return api_call_continuation::run_original;
        }

        if (nb::isinstance<nb::bool_>(result))
        {
            return nb::cast<bool>(result) ? api_call_continuation::intercept : api_call_continuation::run_original;
        }

        return nb::cast<api_call_continuation>(result);
    }

    instruction_hook_continuation coerce_instruction_continuation(nb::handle result)
    {
        if (result.is_none())
        {
            return instruction_hook_continuation::run_instruction;
        }

        if (nb::isinstance<nb::bool_>(result))
        {
            return nb::cast<bool>(result) ? instruction_hook_continuation::skip_instruction
                                          : instruction_hook_continuation::run_instruction;
        }

        return nb::cast<instruction_hook_continuation>(result);
    }

    memory_violation_continuation coerce_memory_violation_continuation(nb::handle result)
    {
        if (result.is_none())
        {
            return memory_violation_continuation::resume;
        }

        if (nb::isinstance<nb::bool_>(result))
        {
            return nb::cast<bool>(result) ? memory_violation_continuation::resume : memory_violation_continuation::stop;
        }

        return nb::cast<memory_violation_continuation>(result);
    }

    nb::bytes read_memory_bytes(const memory_interface& memory, const uint64_t address, const size_t size)
    {
        const auto data = memory.read_memory(address, size);
        return nb::bytes(reinterpret_cast<const char*>(data.data()), static_cast<nb::ssize_t>(data.size()));
    }

    void write_memory_bytes(memory_interface& memory, const uint64_t address, const nb::bytes& buffer)
    {
        memory.write_memory(address, buffer.data(), buffer.size());
    }

    nb::bytes serialize_state_bytes(windows_emulator& emulator)
    {
        emulator.prepare_serialization();

        utils::buffer_serializer serializer{};
        emulator.serialize(serializer);

        const auto data = serializer.move_buffer();

        return nb::bytes(reinterpret_cast<const char*>(data.data()), static_cast<nb::ssize_t>(data.size()));
    }

    void deserialize_state_bytes(windows_emulator& emulator, const nb::bytes& buffer)
    {
        const auto* begin = reinterpret_cast<const std::byte*>(buffer.data());
        const auto* end = begin + buffer.size();
        utils::buffer_deserializer deserializer{std::span(begin, end)};

        emulator.deserialize(deserializer);
    }

    namespace
    {
        template <typename T>
        T get_kwarg(const nb::kwargs& kwargs, const char* name, T default_value)
        {
            if (!kwargs.contains(name))
            {
                return default_value;
            }

            return nb::cast<T>(kwargs[name]);
        }

        std::vector<std::u16string> parse_arguments(const nb::object& object)
        {
            std::vector<std::u16string> result{};

            if (object.is_none())
            {
                return result;
            }

            const auto seq = nb::cast<nb::sequence>(object);
            result.reserve(static_cast<size_t>(nb::len(seq)));

            for (const auto& item : seq)
            {
                result.emplace_back(u8_to_u16(nb::cast<std::string>(item)));
            }

            return result;
        }

        utils::unordered_insensitive_u16string_map<std::u16string> parse_environment(const nb::object& object)
        {
            utils::unordered_insensitive_u16string_map<std::u16string> result{};

            if (object.is_none())
            {
                return result;
            }

            const auto dict = nb::cast<nb::dict>(object);

            for (const auto& item : dict)
            {
                result.emplace(
                    u8_to_u16(nb::cast<std::string>(item.first)), u8_to_u16(nb::cast<std::string>(item.second))
                );
            }

            return result;
        }

        filesystem_mode parse_python_filesystem_mode(const std::string& name)
        {
            const auto mode = parse_filesystem_mode(name);

            if (!mode)
            {
                throw std::invalid_argument("Filesystem mode must be 'ro' or 'rw', not '" + name + "'");
            }

            return *mode;
        }

        void parse_path_mappings(const nb::object& object, std::vector<mount_spec>& mounts)
        {
            if (object.is_none())
            {
                return;
            }

            const auto dict = nb::cast<nb::dict>(object);

            for (const auto& item : dict)
            {
                mounts.push_back(
                    mount_spec{
                        .host_path = nb::cast<std::filesystem::path>(item.second),
                        .guest_path = windows_path{nb::cast<std::filesystem::path>(item.first)},
                    }
                );
            }
        }

        void parse_mounts(const nb::object& object, std::vector<mount_spec>& mounts)
        {
            if (object.is_none())
            {
                return;
            }

            for (const auto& item : nb::cast<nb::sequence>(object))
            {
                std::vector<nb::object> fields{};

                for (const auto& field : nb::cast<nb::sequence>(item))
                {
                    fields.push_back(nb::borrow(field));
                }

                if (fields.size() != 2 && fields.size() != 3)
                {
                    throw std::invalid_argument("Mounts must be [(host_path, guest_path[, mode]), ...]");
                }

                mount_spec spec{
                    .host_path = nb::cast<std::filesystem::path>(fields[0]),
                    .guest_path = windows_path{nb::cast<std::filesystem::path>(fields[1])},
                };

                if (fields.size() == 3)
                {
                    spec.mode = parse_python_filesystem_mode(nb::cast<std::string>(fields[2]));
                }

                mounts.push_back(std::move(spec));
            }
        }

        std::unordered_map<uint16_t, uint16_t> parse_port_mappings(const nb::object& object)
        {
            std::unordered_map<uint16_t, uint16_t> result{};

            if (object.is_none())
            {
                return result;
            }

            const auto dict = nb::cast<nb::dict>(object);

            for (const auto& item : dict)
            {
                result.emplace(nb::cast<uint16_t>(item.first), nb::cast<uint16_t>(item.second));
            }

            return result;
        }

        network::network_mode get_network_mode(const nb::kwargs& kwargs)
        {
            if (!kwargs.contains("network"))
            {
                return network::network_mode::offline;
            }

            const nb::object value = kwargs["network"];

            if (!nb::isinstance<nb::str>(value))
            {
                throw nb::type_error(R"(network must be a string: "offline" or "live")");
            }

            return network::parse_network_mode(nb::cast<std::string>(value));
        }

        emulator_settings make_emulator_settings(const nb::kwargs& kwargs)
        {
            emulator_settings settings{};
            settings.process_id = get_kwarg<uint32_t>(kwargs, "process_id", 4);
            settings.first_thread_id = get_kwarg<uint32_t>(kwargs, "first_thread_id", 8);
            settings.disable_logging = get_kwarg<bool>(kwargs, "disable_logging", false);
            settings.use_relative_time = get_kwarg<bool>(kwargs, "use_relative_time", false);
            settings.elevated = get_kwarg<bool>(kwargs, "elevated", false);
            settings.populated_system = get_kwarg<bool>(kwargs, "populated_system", false);
            settings.hypervisor_present = get_kwarg<bool>(kwargs, "hypervisor_present", false);
            settings.secure_platform = get_kwarg<bool>(kwargs, "secure_platform", false);

            if (kwargs.contains("clock_profile"))
            {
                const auto profile = nb::cast<nb::dict>(kwargs["clock_profile"]);

                if (nb::len(profile) != 4)
                {
                    throw std::invalid_argument("Execution clock requires exactly four profile fields");
                }

                settings.clock_profile = utils::execution_clock_profile{
                    .epoch_100ns = nb::cast<uint64_t>(profile["epoch_100ns"]),
                    .initial_elapsed_100ns = nb::cast<uint64_t>(profile["initial_elapsed_100ns"]),
                    .tsc_frequency_hz = nb::cast<uint64_t>(profile["tsc_frequency_hz"]),
                    .ticks_per_instruction = nb::cast<uint64_t>(profile["ticks_per_instruction"]),
                };
            }

            settings.emulation_root = get_kwarg<std::filesystem::path>(kwargs, "emulation_root", {});

            settings.registry_directory = get_kwarg<std::filesystem::path>(
                kwargs, "registry_directory", std::filesystem::path{"./registry"}
            );

            if (kwargs.contains("registry_profile"))
            {
                if (kwargs.contains("registry_directory"))
                {
                    throw std::invalid_argument("Registry profile excludes hive directory inputs");
                }

                const auto input = nb::cast<nb::dict>(kwargs["registry_profile"]);

                if (nb::len(input) != 3)
                {
                    throw std::invalid_argument("Registry profile requires user_sid, keys and aliases");
                }

                registry_profile profile{};
                profile.user_sid = nb::cast<std::string>(input["user_sid"]);

                const auto keys = nb::cast<nb::list>(input["keys"]);

                if (nb::len(keys) > 4096)
                {
                    throw std::invalid_argument("Registry profile key bound exceeded");
                }

                size_t total = 0;

                for (const auto item : keys)
                {
                    const auto row = nb::cast<nb::dict>(item);

                    if (nb::len(row)
                        != 6 + (row.contains("security") ? 1 : 0) + (row.contains("subkey_information") ? 1 : 0)
                            + (row.contains("cached_information") ? 1 : 0) + (row.contains("name_information") ? 1 : 0))
                    {
                        throw std::invalid_argument("Registry profile row shape mismatch");
                    }

                    registry_profile_key key{};
                    key.path = nb::cast<std::filesystem::path>(row["path"]);
                    key.status = nb::cast<uint32_t>(row["status"]);
                    key.complete_values = nb::cast<bool>(row["complete_values"]);

                    if (row.contains("name_information"))
                    {
                        const auto raw = nb::cast<nb::bytes>(row["name_information"]);

                        if (raw.size() < 4 || raw.size() > 65536)
                        {
                            throw std::invalid_argument("Registry name information has an invalid size");
                        }

                        total += raw.size();

                        key.name_information.emplace(
                            reinterpret_cast<const uint8_t*>(raw.c_str()),
                            reinterpret_cast<const uint8_t*>(raw.c_str()) + raw.size()
                        );
                    }

                    if (row.contains("cached_information"))
                    {
                        const auto raw = nb::cast<nb::bytes>(row["cached_information"]);

                        if (raw.size() != sizeof(KEY_CACHED_INFORMATION))
                        {
                            throw std::invalid_argument("Registry cached information has an invalid size");
                        }

                        total += raw.size();

                        key.cached_information.emplace(
                            reinterpret_cast<const uint8_t*>(raw.c_str()),
                            reinterpret_cast<const uint8_t*>(raw.c_str()) + raw.size()
                        );
                    }

                    if (row.contains("subkey_information"))
                    {
                        const auto children = nb::cast<nb::list>(row["subkey_information"]);

                        if (nb::len(children) > 32768)
                        {
                            throw std::invalid_argument("Registry child information count exceeds its bound");
                        }

                        key.subkey_information.emplace();

                        for (const auto child : children)
                        {
                            const auto classes = nb::cast<nb::list>(child);

                            if (nb::len(classes) != 2)
                            {
                                throw std::invalid_argument(
                                    "Registry child information requires basic and node records"
                                );
                            }

                            std::array<std::vector<uint8_t>, 2> records;

                            for (size_t i = 0; i < records.size(); ++i)
                            {
                                const auto raw = nb::cast<nb::bytes>(classes[i]);
                                total += raw.size();

                                if (raw.size() > 65536 || total > 64 * 1024 * 1024)
                                {
                                    throw std::invalid_argument("Registry child information byte bound exceeded");
                                }

                                records[i].assign(
                                    reinterpret_cast<const uint8_t*>(raw.c_str()),
                                    reinterpret_cast<const uint8_t*>(raw.c_str()) + raw.size()
                                );
                            }

                            key.subkey_information->push_back(std::move(records));
                        }
                    }

                    const auto values = nb::cast<nb::list>(row["values"]);

                    if (nb::len(values) > 32768)
                    {
                        throw std::invalid_argument("Registry profile value count exceeds its bound");
                    }

                    for (const auto value_item : values)
                    {
                        const auto value = nb::cast<nb::dict>(value_item);

                        if (nb::len(value) != 3)
                        {
                            throw std::invalid_argument("Registry profile value shape mismatch");
                        }

                        const auto raw = nb::cast<nb::bytes>(value["data"]);
                        total += raw.size();

                        if (raw.size() > 1024 * 1024 || total > 64 * 1024 * 1024)
                        {
                            throw std::invalid_argument("Registry profile byte bound exceeded");
                        }

                        registry_profile_value entry{};
                        entry.name = nb::cast<std::string>(value["name"]);
                        entry.type = nb::cast<uint32_t>(value["type"]);

                        entry.data.assign(
                            reinterpret_cast<const std::byte*>(raw.c_str()),
                            reinterpret_cast<const std::byte*>(raw.c_str()) + raw.size()
                        );

                        key.values.push_back(std::move(entry));
                    }

                    if (!row["value_order"].is_none())
                    {
                        const auto names = nb::cast<nb::list>(row["value_order"]);

                        if (nb::len(names) > 32768)
                        {
                            throw std::invalid_argument("Registry order count exceeds its bound");
                        }

                        for (const auto name : names)
                        {
                            if (nb::cast<std::string>(name).size() > 16383)
                            {
                                throw std::invalid_argument("Registry order name exceeds its bound");
                            }
                        }

                        key.value_order = nb::cast<std::vector<std::string>>(row["value_order"]);
                    }

                    if (!row["subkey_order"].is_none())
                    {
                        const auto names = nb::cast<nb::list>(row["subkey_order"]);

                        if (nb::len(names) > 32768)
                        {
                            throw std::invalid_argument("Registry order count exceeds its bound");
                        }

                        for (const auto name : names)
                        {
                            if (nb::cast<std::string>(name).size() > 16383)
                            {
                                throw std::invalid_argument("Registry order name exceeds its bound");
                            }
                        }

                        key.subkey_order = nb::cast<std::vector<std::string>>(row["subkey_order"]);
                    }

                    if (row.contains("security"))
                    {
                        const auto security = nb::cast<nb::dict>(row["security"]);

                        if (nb::len(security) != 3)
                        {
                            throw std::invalid_argument("Registry security row shape mismatch");
                        }

                        const auto raw = nb::cast<nb::bytes>(security["descriptor"]);

                        if (raw.size() > 65536)
                        {
                            throw std::invalid_argument("Registry security descriptor bound exceeded");
                        }

                        registry_key_security entry{};
                        entry.token_sha256 = nb::cast<std::string>(security["token_sha256"]);
                        entry.source_sha256 = nb::cast<std::string>(security["source_sha256"]);

                        entry.descriptor.assign(
                            reinterpret_cast<const uint8_t*>(raw.c_str()),
                            reinterpret_cast<const uint8_t*>(raw.c_str()) + raw.size()
                        );

                        key.security = std::move(entry);
                    }

                    profile.keys.push_back(std::move(key));
                }

                if (nb::len(nb::cast<nb::list>(input["aliases"])) > 32)
                {
                    throw std::invalid_argument("Registry alias count exceeds its bound");
                }

                for (const auto item : nb::cast<nb::list>(input["aliases"]))
                {
                    const auto alias = nb::cast<nb::list>(item);

                    if (nb::len(alias) != 2)
                    {
                        throw std::invalid_argument("Registry alias requires exactly two explicit paths");
                    }

                    profile.aliases.emplace_back(
                        nb::cast<std::filesystem::path>(alias[0]), nb::cast<std::filesystem::path>(alias[1])
                    );
                }

                settings.registry_input = std::move(profile);
                settings.load_registry = false;
            }

            settings.root_mode = parse_python_filesystem_mode(
                get_kwarg<std::string>(kwargs, "root_mode", std::string(to_string(default_root_mode)))
            );

            parse_path_mappings(
                kwargs.contains("path_mappings") ? kwargs["path_mappings"] : nb::none(), settings.mounts
            );

            parse_mounts(kwargs.contains("mounts") ? kwargs["mounts"] : nb::none(), settings.mounts);

            if (kwargs.contains("volume_device_mappings"))
            {
                const auto mappings = nb::cast<nb::dict>(kwargs["volume_device_mappings"]);

                for (const auto& item : mappings)
                {
                    const auto drive = nb::cast<std::string>(item.first);

                    if (drive.size() != 2 || drive[1] != ':')
                    {
                        throw std::invalid_argument("Volume mapping key must be a DOS drive name");
                    }

                    if (!settings.volume_device_mappings
                             .emplace(drive[0], nb::cast<std::filesystem::path>(item.second).u16string())
                             .second)
                    {
                        throw std::invalid_argument("Duplicate volume mapping");
                    }
                }
            }

            if (kwargs.contains("owned_filesystem_snapshot"))
            {
                const auto input = nb::cast<nb::dict>(kwargs["owned_filesystem_snapshot"]);
                const bool shared = input.contains("shared_catalog") && nb::cast<bool>(input["shared_catalog"]);
                const bool volume = input.contains("volume_information");

                if (nb::len(input) != (shared ? 4 : 3) + (volume ? 1 : 0))
                {
                    throw std::invalid_argument(
                        "Owned filesystem snapshot requires namespace, backing_directory and rows"
                    );
                }

                const auto strict_path = [](const nb::handle value) {
                    const auto name = nb::cast<std::string>(value);

                    if (name.size() < 3 || name.size() > 32767 || name[1] != ':' || name[2] != '\\'
                        || !((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z')))
                    {
                        throw std::invalid_argument("Owned filesystem requires an absolute ASCII DOS path");
                    }

                    for (size_t index = 0; index < name.size(); ++index)
                    {
                        const auto ch = static_cast<unsigned char>(name[index]);

                        if (ch < 32 || ch > 126 || ch == '/' || ch == '*' || ch == '?' || ch == '"' || ch == '<'
                            || ch == '>' || ch == '|' || (ch == ':' && index != 1))
                        {
                            throw std::invalid_argument("Unqualified owned filesystem alias");
                        }
                    }

                    size_t start = 3;

                    while (start < name.size())
                    {
                        auto end = name.find('\\', start);

                        if (end == std::string::npos)
                        {
                            end = name.size();
                        }

                        const auto component = name.substr(start, end - start);

                        if (component.empty() || component == "." || component == ".." || component.back() == '.'
                            || component.back() == ' ' || end + 1 == name.size())
                        {
                            throw std::invalid_argument("Unqualified owned filesystem component");
                        }

                        start = end + 1;
                    }

                    return windows_path{std::filesystem::path{name}};
                };

                owned_filesystem_snapshot snapshot{};
                snapshot.name_space = strict_path(input["namespace"]);
                snapshot.shared_catalog = shared;

                if (volume)
                {
                    const auto data = nb::cast<nb::bytes>(input["volume_information"]);

                    snapshot.volume_information.assign(
                        reinterpret_cast<const uint8_t*>(data.c_str()),
                        reinterpret_cast<const uint8_t*>(data.c_str()) + data.size()
                    );
                }

                snapshot.backing_directory = nb::cast<std::filesystem::path>(input["backing_directory"]);

                const auto rows = nb::cast<nb::list>(input["rows"]);

                if (nb::len(rows) > (shared ? 128u : 64u))
                {
                    throw std::invalid_argument("Owned filesystem path count exceeds its bound");
                }

                size_t total_content = 0;

                for (const auto item : rows)
                {
                    const auto row = nb::cast<nb::dict>(item);
                    const bool query = row.contains("query_metadata");

                    if (nb::len(row) != 4 + (query ? 1 : 0))
                    {
                        throw std::invalid_argument("Owned filesystem row shape mismatch");
                    }

                    owned_file_snapshot entry{};
                    entry.path = strict_path(row["path"]);
                    entry.relative_name = u8_to_u16(nb::cast<std::string>(row["path"])).substr(2);

                    if (query)
                    {
                        const auto data = nb::cast<nb::bytes>(row["query_metadata"]);

                        if (data.size() != 16)
                        {
                            throw std::invalid_argument("Owned file query metadata layout mismatch");
                        }

                        entry.query_metadata.emplace();
                        std::memcpy(entry.query_metadata->data(), data.c_str(), data.size());
                    }

                    const auto standard = nb::cast<nb::bytes>(row["standard"]);
                    const auto basic = nb::cast<nb::bytes>(row["basic"]);
                    const auto content = nb::cast<nb::bytes>(row["content"]);

                    total_content += content.size();

                    if (standard.size() != entry.standard.size() || basic.size() != entry.basic.size()
                        || content.size() > (shared ? 64 : 4) * 1024 * 1024
                        || total_content > (shared ? 256 : 16) * 1024 * 1024)
                    {
                        throw std::invalid_argument("Owned filesystem metadata/content layout exceeds its bound");
                    }

                    std::memcpy(entry.standard.data(), standard.c_str(), standard.size());
                    std::memcpy(entry.basic.data(), basic.c_str(), basic.size());

                    entry.content.assign(
                        reinterpret_cast<const uint8_t*>(content.c_str()),
                        reinterpret_cast<const uint8_t*>(content.c_str()) + content.size()
                    );

                    snapshot.entries.push_back(std::move(entry));
                }

                settings.owned_filesystem = std::move(snapshot);
            }

            settings.port_mappings = parse_port_mappings(
                kwargs.contains("port_mappings") ? kwargs["port_mappings"] : nb::none()
            );

            settings.fake_env.number_of_processors = get_kwarg<uint32_t>(kwargs, "number_of_processors", 4);
            settings.fake_env.nt_product_type = static_cast<uint8_t>(get_kwarg<uint32_t>(kwargs, "nt_product_type", 1));
            settings.network = get_network_mode(kwargs);

            return settings;
        }

        application_settings make_application_settings(
            const nb::object& application,
            const nb::object& args,
            const nb::kwargs& kwargs
        )
        {
            application_settings settings{};
            settings.application = nb::cast<std::filesystem::path>(application);
            settings.working_directory = get_kwarg<std::filesystem::path>(kwargs, "working_directory", {});
            settings.arguments = parse_arguments(args);

            settings.environment = parse_environment(
                kwargs.contains("environment") ? kwargs["environment"] : nb::none()
            );

            if (kwargs.contains("command_line") && !kwargs["command_line"].is_none())
            {
                settings.command_line = u8_to_u16(nb::cast<std::string>(kwargs["command_line"]));
            }

            if (kwargs.contains("launch_parameters"))
            {
                const auto parameters = nb::cast<nb::dict>(kwargs["launch_parameters"]);

                if (nb::len(parameters) != 5 || !parameters.contains("command_line")
                    || !parameters.contains("environment_block") || !parameters.contains("current_directory")
                    || !parameters.contains("window_flags") || !parameters.contains("show_window"))
                {
                    throw std::invalid_argument(
                        "Child launch requires command_line, current_directory, environment_block, window_flags and "
                        "show_window"
                    );
                }

                process_launch_parameters launch{};
                launch.command_line = u8_to_u16(nb::cast<std::string>(parameters["command_line"]));
                launch.current_directory = u8_to_u16(nb::cast<std::string>(parameters["current_directory"]));
                launch.environment_block = u8_to_u16(nb::cast<std::string>(parameters["environment_block"]));
                launch.window_flags = nb::cast<uint32_t>(parameters["window_flags"]);
                launch.show_window = nb::cast<uint32_t>(parameters["show_window"]);

                if (launch.command_line.empty() || launch.command_line.size() >= 32767
                    || launch.current_directory.empty() || launch.current_directory.size() >= 32767
                    || launch.current_directory.find(u'\0') != std::u16string::npos
                    || windows_path{std::filesystem::path{launch.current_directory}} != settings.working_directory
                    || launch.command_line.find(u'\0') != std::u16string::npos || launch.environment_block.size() < 2
                    || launch.environment_block.size() > 65536
                    || !launch.environment_block.ends_with(std::u16string_view{u"\0\0", 2})
                    || launch.environment_block.find(std::u16string_view{u"\0\0", 2})
                        != launch.environment_block.size() - 2
                    || launch.window_flags != 1 || launch.show_window != 1 || !settings.environment.empty()
                    || !settings.arguments.empty())
                {
                    throw std::invalid_argument("Unsupported child launch parameters");
                }

                settings.launch_parameters = std::move(launch);
            }

            return settings;
        }

        backend_type get_backend_type(const nb::kwargs& kwargs)
        {
            return get_kwarg<backend_type>(kwargs, "backend", backend_type::unicorn);
        }

        std::unique_ptr<guest_machine> create_machine(const PEMachineType machine, const nb::kwargs& kwargs)
        {
            if (machine == PEMachineType::ARM64 && !kwargs.contains("backend"))
            {
                return create_emulator_for_machine(get_machine_type(machine));
            }

            return create_emulator_for_machine(get_machine_type(machine), get_backend_type(kwargs));
        }

        PEMachineType get_empty_machine(const nb::kwargs& kwargs)
        {
            const auto architecture = get_kwarg<std::string>(kwargs, "architecture", "x86_64");

            if (architecture == "x86_64")
            {
                return PEMachineType::AMD64;
            }

            if (architecture == "arm64")
            {
                return PEMachineType::ARM64;
            }

            throw std::invalid_argument("architecture must be 'x86_64' or 'arm64'");
        }

        class python_dns_lookup : public network::dns_lookup
        {
          public:
            python_dns_lookup(
                nb::object callback,
                std::unique_ptr<network::dns_lookup> fallback,
                const bool allow_host_fallback
            )
                : callback_(std::move(callback)),
                  fallback_(std::move(fallback)),
                  allow_host_fallback_(allow_host_fallback)
            {
            }

            std::vector<network::address> resolve_host(
                const std::string_view hostname,
                const std::optional<int> family
            ) override
            {
                const std::string host_str(hostname);
                std::vector<network::address> results{};
                bool fall_back = false;

                {
                    nb::gil_scoped_acquire gil{};

                    try
                    {
                        nb::object fam = family ? nb::cast(*family) : nb::none();
                        nb::object ret = callback_(nb::str(host_str.c_str()), fam);

                        if (ret.is_none())
                        {
                            if (!this->allow_host_fallback_)
                            {
                                throw std::runtime_error("Isolated DNS request has no recorded response: " + host_str);
                            }

                            fall_back = true;
                        }
                        else
                        {
                            for (auto item : ret)
                            {
                                const auto ip = nb::cast<std::string>(item);

                                // Set the bytes via inet_pton; the address
                                // ctor re-resolves through the host getaddrinfo, which
                                // would defeat the override.
                                network::address addr{};
                                in_addr v4{};
                                in6_addr v6{};

                                if (inet_pton(AF_INET, ip.c_str(), &v4) == 1)
                                {
                                    addr.set_ipv4(v4);
                                    results.push_back(addr);
                                }
                                else if (inet_pton(AF_INET6, ip.c_str(), &v6) == 1)
                                {
                                    addr.set_ipv6(v6);
                                    results.push_back(addr);
                                }
                                else if (!this->allow_host_fallback_)
                                {
                                    throw std::invalid_argument(
                                        "Isolated DNS response contains an invalid numeric address"
                                    );
                                }
                            }
                        }
                    }
                    catch (const std::exception& e)
                    {
                        if (!this->allow_host_fallback_)
                        {
                            throw std::runtime_error(std::string("Isolated DNS resolution stopped: ") + e.what());
                        }

                        std::fprintf(stderr, "[sogen] dns_resolver failed for %s: %s\n", host_str.c_str(), e.what());
                        fall_back = true;
                    }
                }

                // Outside the GIL: in live mode the fallback blocks on the host
                // getaddrinfo, and start() runs with the GIL released so a
                // Python watchdog thread keeps moving during a slow lookup.
                if (fall_back)
                {
                    return this->fallback_->resolve_host(hostname, family);
                }

                return results;
            }

          private:
            nb::object callback_;
            std::unique_ptr<network::dns_lookup> fallback_;
            bool allow_host_fallback_;
        };

        emulator_interfaces make_emulator_interfaces(const nb::kwargs& kwargs, const network::network_mode network_mode)
        {
            emulator_interfaces interfaces{};
            const auto mode = get_kwarg<std::string>(kwargs, "network_mode", "host");

            if (mode != "host" && mode != "isolated" && mode != "loopback")
            {
                throw std::invalid_argument("network_mode must be host, isolated or loopback");
            }

            const bool isolated = mode != "host";

            if (kwargs.contains("dns_resolver"))
            {
                nb::object resolver = kwargs["dns_resolver"];

                if (!resolver.is_none())
                {
                    interfaces.dns_lookup = std::make_unique<python_dns_lookup>(
                        std::move(resolver), network::create_dns_lookup(network_mode), !isolated
                    );
                }
            }

            if (isolated)
            {
                if (!interfaces.dns_lookup)
                {
                    throw std::invalid_argument("Isolated networking requires an explicit DNS resolver");
                }

                if (mode == "isolated")
                {
                    interfaces.socket_factory = network::create_static_socket_factory();
                }
                else
                {
                    interfaces.socket_factory = std::make_unique<network::socket_factory>(true);
                }
            }

            return interfaces;
        }
    }

    std::unique_ptr<windows_emulator> create_empty_emulator(const nb::kwargs& kwargs)
    {
        const auto settings = make_emulator_settings(kwargs);

        return std::make_unique<windows_emulator>(
            create_machine(get_empty_machine(kwargs), kwargs),
            settings,
            emulator_callbacks{},
            make_emulator_interfaces(kwargs, settings.network)
        );
    }

    std::unique_ptr<windows_emulator> create_application_emulator(
        const nb::object& application,
        const nb::object& args,
        const nb::kwargs& kwargs
    )
    {
        auto app_settings = make_application_settings(application, args, kwargs);
        const auto settings = make_emulator_settings(kwargs);
        auto machine = create_machine(get_application_machine(settings, app_settings), kwargs);

        auto win_emu = std::make_unique<windows_emulator>(
            std::move(machine),
            std::move(app_settings),
            settings,
            emulator_callbacks{},
            make_emulator_interfaces(kwargs, settings.network)
        );

        // drivers=[path, ...]: kernel drivers (.sys) from the host, loaded into the process when it starts.
        if (kwargs.contains("drivers") && !kwargs["drivers"].is_none())
        {
            for (const auto& driver : nb::cast<nb::sequence>(kwargs["drivers"]))
            {
                win_emu->drivers.add_driver(nb::cast<std::filesystem::path>(driver));
            }
        }

        return win_emu;
    }
}
