#include "../std_include.hpp"
#include "kernel_files.hpp"

#include "kernel_internal.hpp"
#include "kernel_export_names.hpp"
#include "../filesystem/file_system.hpp"
#include "kernel_address_space.hpp"
#include "system_population.hpp"

namespace sogen::kernel
{
    namespace
    {
        // The base an image file of the kernel prefers. It is mapped elsewhere, which changes nothing in it: the
        // stubs do not depend on where they are.
        constexpr uint64_t file_image_base = 0x140000000ULL;

        // "\SystemRoot\system32\drivers\x.sys" under the system root.
        std::optional<windows_path> system_file_path(const windows_path& system_root, std::string_view module_path)
        {
            constexpr std::string_view prefix = "\\SystemRoot\\";

            if (!module_path.starts_with(prefix))
            {
                return std::nullopt;
            }

            module_path.remove_prefix(prefix.size());

            auto path = system_root;

            while (!module_path.empty())
            {
                const auto end = module_path.find('\\');
                path = path / std::string(module_path.substr(0, end));
                module_path = end == std::string_view::npos ? std::string_view{} : module_path.substr(end + 1);
            }

            return path;
        }
    }

    std::string driver_routine_name(const size_t number)
    {
        return std::string(driver_dispatch_name) + " " + std::to_string(number);
    }

    system_export_table system_exports(const mapped_module* ntdll)
    {
        constexpr std::string_view kernel_name = "ntoskrnl.exe";
        constexpr std::string_view hal_name = "hal.dll";

        // A variable of the kernel the emulator knows no size of gets room for a few pointers.
        constexpr uint32_t unknown_data_size = 0x40;

        system_export_table table{};

        // The kernel has the functions hal.dll once had, and a driver imports them from either.
        std::unordered_map<std::string_view, uint32_t> kernel_traps{};

        // The routines the kernel does not export are stubs the image has for the emulator's own use.
        std::vector<std::pair<std::string_view, uint32_t>> internal_routines{};

        // The routines of each driver the kernel plays, by the driver's module and the routine's name.
        std::map<std::pair<std::string_view, std::string_view>, uint32_t> driver_traps{};
        std::unordered_map<std::string_view, uint32_t> data_sizes{};
        const auto& apis = api_definitions();

        for (size_t i = 0; i < apis.size(); ++i)
        {
            const auto trap = static_cast<uint32_t>(trap_api_first + i);

            if (apis[i].internal && apis[i].module != kernel_name)
            {
                driver_traps.try_emplace(std::pair{apis[i].module, apis[i].name}, trap);
                continue;
            }

            if (apis[i].internal)
            {
                internal_routines.emplace_back(apis[i].name, trap);
                continue;
            }

            if (apis[i].module == kernel_name || apis[i].module == hal_name)
            {
                kernel_traps.try_emplace(apis[i].name, trap);
                continue;
            }

            table.by_module[std::string(apis[i].module)].push_back(
                image_export{.name = std::string(apis[i].name), .trap_id = trap}
            );
        }

        for (const auto& data : data_definitions())
        {
            data_sizes.try_emplace(data.name, data.size);
        }

        std::unordered_map<std::string, uint32_t> missing{};

        const auto function = [&](const std::string_view module, const std::string_view name) {
            image_export entry{.name = std::string(name)};

            if (const auto trap = kernel_traps.find(name); trap != kernel_traps.end())
            {
                entry.trap_id = trap->second;
                return entry;
            }

            const auto alias = ntdll_alias(name);

            if (const auto target = ntdll ? ntdll->find_export(alias ? *alias : name) : 0)
            {
                entry.forward_target = target;
                return entry;
            }

            const auto [position, is_new] = missing.try_emplace(
                entry.name, static_cast<uint32_t>(table.unimplemented.size())
            );

            if (is_new)
            {
                table.unimplemented.push_back(std::string(module) + "!" + entry.name);
            }

            entry.trap_id = trap_thunk_first + position->second;

            return entry;
        };

        auto& kernel_exports = table.by_module[std::string(kernel_name)];
        std::set<std::string_view> listed{};

        for (const auto name : known_kernel_functions)
        {
            listed.insert(name);
            kernel_exports.push_back(function(kernel_name, name));
        }

        for (const auto name : known_kernel_variables)
        {
            listed.insert(name);

            const auto size = data_sizes.find(name);

            kernel_exports.push_back(
                image_export{
                    .name = std::string(name),
                    .is_data = true,
                    .data_size = size == data_sizes.end() ? unknown_data_size : size->second,
                }
            );
        }

        // What the emulator has under a name of its own, or from a Windows that still exported it.
        for (const auto& [name, trap] : kernel_traps)
        {
            if (!listed.contains(name))
            {
                kernel_exports.push_back(image_export{.name = std::string(name), .trap_id = trap});
            }
        }

        for (const auto& data : data_definitions())
        {
            if (!listed.contains(data.name))
            {
                kernel_exports.push_back(
                    image_export{.name = std::string(data.name), .is_data = true, .data_size = data.size}
                );
            }
        }

        auto& hal_exports = table.by_module[std::string(hal_name)];

        for (const auto name : known_hal_exports)
        {
            hal_exports.push_back(function(kernel_name, name));
        }

        // The other modules export what theirs do on Windows: what the emulator implements of it, and the rest as
        // functions that say they are missing.
        const auto complete = [&](const std::string_view module, const std::span<const std::string_view> names) {
            auto& exports = table.by_module[std::string(module)];
            std::set<std::string, std::less<>> present{};

            for (const auto& entry : exports)
            {
                present.insert(entry.name);
            }

            for (const auto name : names)
            {
                if (!present.contains(name))
                {
                    const auto trap = static_cast<uint32_t>(trap_thunk_first + table.unimplemented.size());

                    table.unimplemented.push_back(std::string(module) + "!" + std::string(name));
                    exports.push_back(image_export{.name = std::string(name), .trap_id = trap});
                }
            }
        };

        complete("CI.dll", known_code_integrity_exports);
        complete("cng.sys", known_cng_exports);

        // A driver the kernel plays has as many routines in its module as the driver of Windows has in its major
        // functions, all of them the one routine the emulator has for the driver; a routine for each one the driver
        // fills in of FAST_IO_DISPATCH; and room for that table where the driver keeps it in its image.
        for (const auto& driver : system_population::system_drivers)
        {
            const auto trap = driver_traps.find(std::pair{driver.module, driver_dispatch_name});

            if (trap == driver_traps.end())
            {
                continue;
            }

            auto& exports = table.by_module[std::string(driver.module)];

            for (size_t number = 1; number <= std::ranges::max(driver.routines); ++number)
            {
                exports.push_back(
                    image_export{.name = driver_routine_name(number), .trap_id = trap->second, .internal = true}
                );
            }

            for (size_t i = 0; i < driver.fast_routines.size(); ++i)
            {
                const auto fast = driver_traps.find(std::pair{driver.module, fast_io_names.at(i)});

                if (driver.fast_routines.at(i) == system_population::fast_io_routine::own && fast != driver_traps.end())
                {
                    exports.push_back(
                        image_export{
                            .name = std::string(fast_io_names.at(i)),
                            .trap_id = fast->second,
                            .internal = true,
                        }
                    );
                }
            }

            if (driver.fast_io == system_population::fast_io_place::image)
            {
                exports.push_back(
                    image_export{
                        .name = std::string(fast_io_table_name),
                        .is_data = true,
                        .data_size = system_population::fast_io_dispatch_size,
                        .internal = true,
                    }
                );
            }
        }

        for (const auto& [name, trap] : internal_routines)
        {
            kernel_exports.push_back(image_export{.name = std::string(name), .trap_id = trap, .internal = true});
        }

        kernel_exports.push_back(
            image_export{
                .name = std::string(queued_spin_locks_name),
                .is_data = true,
                .data_size = queued_lock_count * static_cast<uint32_t>(queued_lock_stride),
                .internal = true,
            }
        );

        kernel_exports.push_back(
            image_export{.name = std::string(kernel_return_stub_name), .trap_id = trap_kernel_return, .internal = true}
        );

        kernel_exports.push_back(
            image_export{.name = std::string(system_thread_stub_name), .trap_id = trap_system_thread, .internal = true}
        );

        return table;
    }

    void provide_system_files(file_system& file_sys, const windows_path& system_root, const module_manager& modules)
    {
        // Each file is the image the kernel maps for the module, with the same header.
        for (const auto& module :
             system_population::listed_kernel_modules(true, system_population::built_kernel_identity))
        {
            const auto path = system_file_path(system_root, module.path);

            if (!path)
            {
                continue;
            }

            // An image has its headers and three sections at the least.
            constexpr uint32_t smallest_image = 0x4000;

            const auto name_start = module.path.rfind('\\') + 1;
            auto name = std::string(module.path.substr(name_start));
            const auto size = std::max(module.size, smallest_image);

            file_sys.provide_file(
                *path,
                size,
                [name = std::move(name), size, stamp = module.time_date_stamp, checksum = module.checksum, &modules] {
                    // The emulated kernel and HAL have their exports; the name they go by in the export directory is
                    // the file's, whatever case the module list spells it in.
                    const auto exports = system_exports(modules.ntdll).by_module;

                    for (const auto& [exporting_module, module_exports] : exports)
                    {
                        if (utils::string::equals_ignore_case(
                                std::string_view{exporting_module}, std::string_view{name}
                            ))
                        {
                            return build_image(
                                exporting_module, file_image_base, module_exports, size, stamp, checksum
                            );
                        }
                    }

                    return build_image(name, file_image_base, {}, size, stamp, checksum);
                }
            );
        }
    }
}
