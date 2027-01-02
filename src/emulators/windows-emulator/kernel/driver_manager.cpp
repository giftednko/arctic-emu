#include "kernel_internal.hpp"
#include "driver_device.hpp"

#include "system_population.hpp"

#include "../syscalls/syscall_utils.hpp"
#include "../registry/registry_utils.hpp"
#include "../threads/user_mode_return.hpp"

#include <utils/io.hpp>

namespace sogen
{

    namespace
    {
        constexpr uint64_t system_call_length = 2;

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

        std::string to_lower(const std::string_view text)
        {
            std::string result(text);

            for (auto& character : result)
            {
                character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
            }

            return result;
        }

        uint64_t align_up_to(const uint64_t value, const uint64_t alignment)
        {
            return (value + alignment - 1) & ~(alignment - 1);
        }

        // The buffers of a request from user mode are user memory. The I/O manager refuses a request whose buffer
        // reaches into the kernel half, before any driver sees it.
        bool is_user_range(const uint64_t address, const uint64_t length)
        {
            return address <= kernel::highest_user_address && length <= kernel::highest_user_address - address + 1;
        }

        bool is_kernel_module(const std::string_view module)
        {
            const auto name = to_lower(module);
            return name == "ntoskrnl.exe" || name == "ntkrnlpa.exe" || name == "ntkrnlmp.exe" || name == "hal.dll";
        }

        // What the emulator has of a module, whatever case its name is spelled in; nothing for most of the listed ones.
        const std::vector<kernel::image_export>* exports_of(
            const kernel::system_export_table& table,
            const std::string_view module
        )
        {
            const auto entry = std::ranges::find_if(table.by_module, [&](const auto& exports) {
                return system_population::is_same_module_file(exports.first, module);
            });

            return entry == table.by_module.end() ? nullptr : &entry->second;
        }
    }

    uint64_t driver_manager::impl::allocate(const size_t size, const bool zero, const bool executable)
    {
        const auto block_size = align_up_to(std::max<uint64_t>(size, 1), 16);
        auto& arena = executable ? this->executable_pool : this->data_pool;

        if (const auto entry = arena.free_blocks.lower_bound(block_size); entry != arena.free_blocks.end())
        {
            const auto address = entry->second;
            const auto available = entry->first;

            arena.free_blocks.erase(entry);
            this->pool_blocks[address] = available;

            if (executable)
            {
                this->executable_pool_blocks.insert(address);
            }

            if (zero)
            {
                const std::vector<std::byte> zeros(static_cast<size_t>(available));
                this->win_emu.memory.write_memory(address, zeros.data(), zeros.size());
            }

            return address;
        }

        if (arena.cursor + block_size > arena.end)
        {
            const auto chunk = std::max<uint64_t>(kernel::pool_chunk_size, align_up_to(block_size, 0x10000));

            // NonPagedPool is executable: drivers copy code into it. Not with memory integrity (HVCI): there the
            // hypervisor lets no page be written and executed, and the pool is for data alone.
            const auto base = this->next_pool_chunk;

            const auto permissions = executable && !this->win_emu.has_secure_platform() ? memory_permission::all
                                                                                        : memory_permission::read_write;

            if (!this->kernel_memory().allocate_memory(base, static_cast<size_t>(chunk), permissions))
            {
                throw std::runtime_error("Failed to allocate kernel pool");
            }

            this->next_pool_chunk += chunk;
            arena.cursor = base;
            arena.end = base + chunk;
        }

        const auto address = arena.cursor;

        arena.cursor += block_size;
        this->pool_blocks[address] = block_size;

        if (executable)
        {
            this->executable_pool_blocks.insert(address);
        }

        return address;
    }

    void driver_manager::impl::free(uint64_t address)
    {
        if (!address)
        {
            return;
        }

        // An object is freed with the header before it.
        if (const auto object = this->object_blocks.find(address); object != this->object_blocks.end())
        {
            address = object->second;
            this->object_blocks.erase(object);
        }

        const auto entry = this->pool_blocks.find(address);

        if (entry == this->pool_blocks.end())
        {
            this->log().warn("Kernel pool free of unknown block 0x%" PRIx64 "\n", address);
            return;
        }

        auto& arena = this->executable_pool_blocks.erase(address) ? this->executable_pool : this->data_pool;
        arena.free_blocks.emplace(entry->second, address);
        this->pool_blocks.erase(entry);
    }

    uint64_t driver_manager::impl::allocate_unicode_string(const std::u16string_view text)
    {
        const auto address = this->allocate(kernel::unicode_string_layout::size + (text.size() + 1) * 2);
        this->write_unicode_string(address, text);

        return address;
    }

    void driver_manager::impl::write_unicode_string(const uint64_t unicode_string, const std::u16string_view text)
    {
        const auto byte_length = static_cast<uint16_t>(text.size() * 2);
        const auto buffer = this->allocate(text.size() * 2 + 2);

        this->win_emu.memory.write_memory(buffer, text.data(), byte_length);

        this->write<uint16_t>(unicode_string + kernel::unicode_string_layout::length, byte_length);

        this->write<uint16_t>(
            unicode_string + kernel::unicode_string_layout::maximum_length, static_cast<uint16_t>(byte_length + 2)
        );

        this->write<uint64_t>(unicode_string + kernel::unicode_string_layout::buffer, buffer);
    }

    std::u16string driver_manager::impl::read_unicode_string(const uint64_t unicode_string) const
    {
        if (!unicode_string)
        {
            return {};
        }

        const auto length = this->read<uint16_t>(unicode_string + kernel::unicode_string_layout::length);
        const auto buffer = this->read<uint64_t>(unicode_string + kernel::unicode_string_layout::buffer);

        if (!buffer || !length)
        {
            return {};
        }

        std::u16string result(length / 2, u'\0');
        this->win_emu.memory.read_memory(buffer, result.data(), result.size() * 2);

        return result;
    }

    void driver_manager::impl::setup()
    {
        if (this->is_setup || this->pending_paths.empty())
        {
            return;
        }

        if (this->win_emu.process.is_wow64_process || !this->win_emu.vcpu(0).x64)
        {
            this->log().error(
                "Kernel drivers need a native x64 process; %zu driver(s) not loaded\n", this->pending_paths.size()
            );

            return;
        }

        if (!this->kernel_memory().supports_kernel_space())
        {
            this->log().error(
                "Kernel drivers need a backend that maps the kernel half of the address space (Unicorn); %zu driver(s) "
                "not loaded\n",
                this->pending_paths.size()
            );

            return;
        }

        this->map_kernel_images();

        for (const auto& path : std::exchange(this->pending_paths, {}))
        {
            std::vector<std::byte> data{};

            if (!utils::io::read_file(path, &data))
            {
                this->log().error("Cannot read driver %s\n", path.string().c_str());
                continue;
            }

            const auto file_name = path.filename().u16string();
            const auto service_name = path.stem().u16string();

            this->load_driver_image(
                data,
                service_name,
                windows_path{u"C:\\Windows\\System32\\drivers\\" + file_name},
                u"\\SystemRoot\\System32\\drivers\\" + file_name
            );
        }
    }

    void driver_manager::impl::map_kernel_images()
    {
        if (this->is_setup)
        {
            return;
        }

        this->is_setup = true;

        this->export_table = kernel::system_exports(this->win_emu.mod_manager.ntdll);

        const auto& exports_by_module = this->export_table.by_module;

        for (const auto& api : kernel::api_definitions())
        {
            this->api_by_index.push_back(api.function);

            this->api_names.push_back(
                api.internal && !is_kernel_module(api.module) ? std::string(api.module) + "!" + std::string(api.name)
                                                              : std::string(api.name)
            );
        }

        // Each image has the size that the list of loaded modules gives for it. The kernel is the root's own
        // ntoskrnl.exe when it has one.
        for (const auto& place : system_population::mapped_kernel_modules)
        {
            constexpr std::string_view system_root = "\\SystemRoot\\";

            const std::string module{system_population::module_file_name(place.path)};
            const auto* mod = module == "ntoskrnl.exe" ? this->map_real_kernel(place.base) : nullptr;

            if (!mod)
            {
                const auto exports = exports_by_module.find(module);

                if (exports == exports_by_module.end())
                {
                    throw std::runtime_error("The emulated " + module + " has no functions");
                }

                const auto image = kernel::build_image(
                    module, place.base, exports->second, place.size, place.time_date_stamp, place.checksum
                );

                if (image.size() != place.size)
                {
                    throw std::runtime_error("The emulated " + module + " does not fit its image size");
                }

                mod = this->win_emu.mod_manager.map_module_from_bytes(
                    image,
                    windows_path{u"C:\\Windows\\" + u8_to_u16(place.path.substr(system_root.size()))},
                    0,
                    this->log(),
                    &this->kernel_memory()
                );

                if (!mod || mod->image_base != place.base)
                {
                    throw std::runtime_error("Failed to map the emulated " + module);
                }
            }

            this->system_modules[to_lower(module)] = mod;

            if (module == "ntoskrnl.exe")
            {
                this->ntoskrnl = mod;
            }
            else if (module == "hal.dll")
            {
                this->hal = mod;
            }

            // A driver imports the kernel's functions from either of the two.
            if (is_kernel_module(module))
            {
                for (const auto& symbol : mod->exports)
                {
                    this->exports_by_name.try_emplace(symbol.name, symbol.address);
                }
            }
            else
            {
                this->note_driver_routines(module, *mod);
            }
        }

        this->map_listed_modules();

        // The functions Windows has and the emulator does not are stubs in the images, and name themselves when
        // called. The thunks for what a driver imports beyond those come after them.
        this->thunk_names = this->export_table.unimplemented;
        this->image_thunk_count = this->thunk_names.size();

        for (const auto& [module, exports] : exports_by_module)
        {
            // A module the machine does not show has no image for its functions to be stubs in.
            const auto mapped = this->system_modules.find(to_lower(module));

            if (mapped == this->system_modules.end())
            {
                continue;
            }

            const auto* image = mapped->second;

            if (this->real_kernel && image == this->ntoskrnl)
            {
                continue;
            }

            for (const auto& entry : exports)
            {
                if (!entry.is_data && !entry.internal && !entry.forward_target
                    && entry.trap_id >= kernel::trap_thunk_first)
                {
                    this->unimplemented_stubs.insert(image->find_export(entry.name));
                }
            }
        }

        this->thunk_region = this->reserve_image_range(kernel::thunk_region_size);

        if (!this->kernel_memory().allocate_memory(
                this->thunk_region, kernel::thunk_region_size, memory_permission::read_exec
            ))
        {
            throw std::runtime_error("Failed to allocate kernel thunks");
        }

        if (this->real_kernel)
        {
            this->route_real_kernel();
        }
        else
        {
            const auto& kernel_exports = exports_by_module.at("ntoskrnl.exe");
            const auto base = this->ntoskrnl->image_base;

            this->kernel_return_stub = base
                + kernel::internal_stub_rva(kernel_exports, kernel::kernel_return_stub_name);

            this->system_thread_stub = base
                + kernel::internal_stub_rva(kernel_exports, kernel::system_thread_stub_name);

            this->worker_thread_start = this->system_thread_stub;
            this->queued_lock_table = base + kernel::internal_data_rva(kernel_exports, kernel::queued_spin_locks_name);

            for (const auto& api : kernel::api_definitions())
            {
                if (api.internal && is_kernel_module(api.module))
                {
                    this->internal_routines.emplace(
                        std::string(api.name), base + kernel::internal_stub_rva(kernel_exports, api.name)
                    );
                }
            }
        }

        this->invalid_request_routine = this->internal_routine("IopInvalidDeviceRequest");
        this->pnp_dispatch_routine = this->internal_routine("IopPnPDispatch");

        this->create_object_types();
        this->locate_debugger_data();
        this->create_process_objects();
        this->cid_table_variable = this->debugger_data_field(kernel::debugger_data_layout::psp_cid_table);
        this->refresh_cid_table();
        this->create_processor_blocks();
        this->initialize_data_exports();
        this->update_module_list();
        this->setup_paging();
        this->complete_debugger_data();
        this->image_file_object();

        this->log().info(
            "Emulated kernel mapped: ntoskrnl.exe at 0x%" PRIx64 ", hal.dll at 0x%" PRIx64 "\n",
            this->ntoskrnl ? this->ntoskrnl->image_base : 0,
            this->hal ? this->hal->image_base : 0
        );
    }

    void driver_manager::impl::note_driver_routines(const std::string_view module, const mapped_module& image)
    {
        const auto* exports = exports_of(this->export_table, module);

        if (!exports)
        {
            return;
        }

        played_driver_image routines{};

        for (const auto& entry : *exports)
        {
            if (!entry.internal)
            {
                continue;
            }

            if (entry.is_data)
            {
                if (entry.name == kernel::fast_io_table_name)
                {
                    routines.fast_table = image.image_base + kernel::internal_data_rva(*exports, entry.name);
                }

                continue;
            }

            const auto address = image.image_base + kernel::internal_stub_rva(*exports, entry.name);

            if (const auto fast = std::ranges::find(kernel::fast_io_names, std::string_view{entry.name});
                fast != kernel::fast_io_names.end())
            {
                routines.fast.at(static_cast<size_t>(fast - kernel::fast_io_names.begin())) = address;
            }
            else
            {
                routines.dispatch.push_back(address);
            }
        }

        if (routines.dispatch.empty())
        {
            return;
        }

        if (const auto* driver = system_population::system_driver_in(module); driver && routines.fast_table)
        {
            this->write_fast_io_dispatch(routines.fast_table, *driver, routines);
        }

        this->driver_routines[to_lower(module)] = std::move(routines);
    }

    void driver_manager::impl::write_fast_io_dispatch(
        const uint64_t table,
        const system_population::system_driver& driver,
        const played_driver_image& image
    )
    {
        // MdlReadComplete and MdlWriteComplete are the two a file system leaves to the kernel.
        constexpr size_t mdl_read_complete = 16;
        constexpr size_t mdl_write_complete = 18;

        const auto exported = [&](const char* name) {
            const auto entry = this->exports_by_name.find(name);
            return entry == this->exports_by_name.end() ? uint64_t{0} : entry->second;
        };

        this->write<uint32_t>(table, system_population::fast_io_dispatch_size);

        for (size_t i = 0; i < driver.fast_routines.size(); ++i)
        {
            uint64_t routine{};

            if (driver.fast_routines.at(i) == system_population::fast_io_routine::own)
            {
                routine = image.fast.at(i);
            }
            else if (driver.fast_routines.at(i) == system_population::fast_io_routine::kernel && i == mdl_read_complete)
            {
                routine = exported("FsRtlMdlReadCompleteDev");
            }
            else if (
                driver.fast_routines.at(i) == system_population::fast_io_routine::kernel && i == mdl_write_complete
            )
            {
                routine = exported("FsRtlMdlWriteCompleteDev");
            }

            this->write<uint64_t>(table + (i + 1) * sizeof(uint64_t), routine);
        }
    }

    void driver_manager::impl::map_listed_modules()
    {
        constexpr std::string_view system_root = "\\SystemRoot\\";

        const auto listed = system_population::listed_kernel_modules(
            this->win_emu.shows_populated_system(), this->win_emu.drivers.kernel_image_identity()
        );

        for (const auto& place : listed)
        {
            const std::string module{system_population::module_file_name(place.path)};
            const auto name = to_lower(module);

            const auto replaced = std::ranges::any_of(this->drivers, [&](const driver_record& driver) {
                return system_population::is_same_module_file(place.path, driver.name);
            });

            if (const auto mapped = this->system_modules.find(name); mapped != this->system_modules.end())
            {
                // Only an image with nothing in it gives way to a driver of its name: the emulator's own modules stay.
                if (replaced && mapped->second->exports.empty() && !this->driver_routines.contains(name))
                {
                    this->win_emu.mod_manager.unmap(mapped->second->image_base, &this->kernel_memory());
                    this->system_modules.erase(mapped);
                }

                continue;
            }

            if (replaced)
            {
                continue;
            }

            if (place.base < kernel_space::listed_driver_base
                || place.base + place.size > kernel_space::listed_driver_base + kernel_space::listed_driver_reserve)
            {
                throw std::runtime_error("The listed " + module + " is outside the room of the listed modules");
            }

            const auto* exports = exports_of(this->export_table, module);

            const auto image = kernel::build_image(
                module,
                place.base,
                exports ? *exports : std::vector<kernel::image_export>{},
                place.size,
                place.time_date_stamp,
                place.checksum
            );

            const auto* mod = image.size() == place.size
                ? this->win_emu.mod_manager.map_module_from_bytes(
                      image,
                      windows_path{u"C:\\Windows\\" + u8_to_u16(place.path.substr(system_root.size()))},
                      0,
                      this->log(),
                      &this->kernel_memory()
                  )
                : nullptr;

            if (!mod || mod->image_base != place.base)
            {
                throw std::runtime_error("Failed to map the listed " + module);
            }

            this->system_modules[name] = mod;
            this->note_driver_routines(module, *mod);
        }
    }

    void driver_manager::impl::initialize_data_exports()
    {
        const auto set = [&](const std::string& name, const auto value) {
            if (const auto entry = this->exports_by_name.find(name); entry != this->exports_by_name.end())
            {
                this->write(entry->second, value);
            }
        };

        set("MmUserProbeAddress", kernel::user_probe_address);
        set("MmSystemRangeStart", kernel::system_range_start);
        set("MmHighestUserAddress", kernel::highest_user_address);
        set("KdDebuggerNotPresent", uint8_t{1});
        set("KeNumberProcessors", static_cast<uint8_t>(this->win_emu.processor_count()));
        set("PsInitialSystemProcess", this->system_process);
        set("SeExports", this->create_se_exports());
        set("FsRtlLegalAnsiCharacterArray", this->allocate(0x100));
        set("HalDispatchTable", uint32_t{4}); // HAL_DISPATCH.Version
        set("Mm64BitPhysicalAddress", uint8_t{1});

        // The build number of a free build: the high bits say that it is no checked build.
        set("NtBuildNumber", uint32_t{0xF0000000} | this->win_emu.version.get_windows_build_number());

        this->set_type_variables();
    }

    uint64_t driver_manager::impl::allocate_sid(
        const uint8_t authority,
        const std::initializer_list<uint32_t> sub_authorities
    )
    {
        const auto sid = this->allocate(8 + sub_authorities.size() * 4);
        const std::array<uint8_t, 8> header{1, static_cast<uint8_t>(sub_authorities.size()), 0, 0, 0, 0, 0, authority};

        this->win_emu.memory.write_memory(sid, header.data(), header.size());

        uint64_t offset = 8;

        for (const auto value : sub_authorities)
        {
            this->write<uint32_t>(sid + offset, value);
            offset += 4;
        }

        return sid;
    }

    // SE_EXPORTS: privilege LUIDs and well-known SIDs, which drivers use to build security descriptors.
    uint64_t driver_manager::impl::create_se_exports()
    {
        constexpr size_t size = 0x400;

        const auto exports = this->allocate(size);

        // Fields the structure gained in later Windows versions point to a valid SID too.
        const auto placeholder = this->allocate_sid(5, {18});

        for (uint64_t offset = 0xB8; offset < size; offset += 8)
        {
            this->write<uint64_t>(exports + offset, placeholder);
        }

        const std::array<uint32_t, 23> privileges{2,  3,  4,  5,  6,  7,  8,  9,  10, 15, 14, 11,
                                                  12, 13, 16, 17, 18, 19, 20, 21, 22, 23, 24};

        for (size_t i = 0; i < privileges.size(); ++i)
        {
            this->write<uint64_t>(exports + i * 8, privileges[i]);
        }

        const std::array<std::pair<uint64_t, uint32_t>, 12> later_privileges{
            {
                {0x168, 25},
                {0x170, 26},
                {0x178, 27},
                {0x190, 28},
                {0x198, 29},
                {0x1A0, 30},
                {0x1A8, 31},
                {0x1B0, 32},
                {0x1B8, 33},
                {0x1C0, 34},
                {0x1C8, 35},
                {0x228, 36},
            },
        };

        for (const auto& [offset, value] : later_privileges)
        {
            this->write<uint64_t>(exports + offset, value);
        }

        const auto set_sid =
            [&](const uint64_t offset, const uint8_t authority, const std::initializer_list<uint32_t> sub_authorities) {
                this->write<uint64_t>(exports + offset, this->allocate_sid(authority, sub_authorities));
            };

        set_sid(0xB8, 0, {0});                  // Null
        set_sid(0xC0, 1, {0});                  // World
        set_sid(0xC8, 2, {0});                  // Local
        set_sid(0xD0, 3, {0});                  // Creator owner
        set_sid(0xD8, 3, {1});                  // Creator group
        set_sid(0xE0, 5, {});                   // NT authority
        set_sid(0xE8, 5, {1});                  // Dialup
        set_sid(0xF0, 5, {2});                  // Network
        set_sid(0xF8, 5, {3});                  // Batch
        set_sid(0x100, 5, {4});                 // Interactive
        set_sid(0x108, 5, {18});                // Local system
        set_sid(0x110, 5, {32, 544});           // Administrators
        set_sid(0x118, 5, {32, 545});           // Users
        set_sid(0x120, 5, {32, 546});           // Guests
        set_sid(0x128, 5, {32, 547});           // Power users
        set_sid(0x130, 5, {32, 548});           // Account operators
        set_sid(0x138, 5, {32, 549});           // System operators
        set_sid(0x140, 5, {32, 550});           // Print operators
        set_sid(0x148, 5, {32, 551});           // Backup operators
        set_sid(0x150, 5, {11});                // Authenticated users
        set_sid(0x158, 5, {12});                // Restricted
        set_sid(0x160, 5, {7});                 // Anonymous logon
        set_sid(0x180, 5, {19});                // Local service
        set_sid(0x188, 5, {20});                // Network service
        set_sid(0x1D0, 5, {17});                // IUSR
        set_sid(0x1D8, 16, {0});                // Untrusted mandatory level
        set_sid(0x1E0, 16, {0x1000});           // Low
        set_sid(0x1E8, 16, {0x2000});           // Medium
        set_sid(0x1F0, 16, {0x3000});           // High
        set_sid(0x1F8, 16, {0x4000});           // System
        set_sid(0x200, 3, {4});                 // Owner rights
        set_sid(0x208, 15, {2, 1});             // All application packages
        set_sid(0x210, 5, {84, 0, 0, 0, 0, 0}); // User-mode drivers

        return exports;
    }

    uint64_t driver_manager::impl::find_ntdll_export(const std::string_view name) const
    {
        const auto* ntdll = this->win_emu.mod_manager.ntdll;
        return ntdll ? ntdll->find_export(name) : 0;
    }

    uint64_t driver_manager::impl::make_thunk(const std::string& qualified_name)
    {
        if (const auto entry = this->thunk_by_name.find(qualified_name); entry != this->thunk_by_name.end())
        {
            return entry->second;
        }

        const auto index = this->thunk_names.size();
        const auto slot = index - this->image_thunk_count;

        if ((slot + 1) * kernel::stub_size > kernel::thunk_region_size)
        {
            throw std::runtime_error("Too many unimplemented kernel imports");
        }

        const auto address = this->thunk_region + slot * kernel::stub_size;
        const auto stub = kernel::make_stub(static_cast<uint32_t>(kernel::trap_thunk_first + index));

        this->win_emu.memory.write_memory(address, stub.data(), stub.size());
        this->thunk_names.push_back(qualified_name);
        this->thunk_by_name.emplace(qualified_name, address);

        return address;
    }

    uint64_t driver_manager::impl::resolve_import(const std::string& module, const std::string& name)
    {
        if (is_kernel_module(module))
        {
            if (const auto entry = this->exports_by_name.find(name); entry != this->exports_by_name.end())
            {
                return entry->second;
            }

            const auto alias = kernel::ntdll_alias(name);

            if (const auto address = this->find_ntdll_export(alias ? *alias : name))
            {
                return address;
            }
        }
        else if (
            const auto system_module = this->system_modules.find(to_lower(module));
            system_module != this->system_modules.end()
        )
        {
            if (const auto address = system_module->second->find_export(name))
            {
                return address;
            }
        }
        else
        {
            for (const auto& driver : this->drivers)
            {
                if (driver.module && to_lower(driver.module->name) == to_lower(module))
                {
                    if (const auto address = driver.module->find_export(name))
                    {
                        return address;
                    }
                }
            }
        }

        return this->make_thunk(module + "!" + name);
    }

    bool driver_manager::impl::is_unimplemented(const uint64_t function) const
    {
        return this->unimplemented_stubs.contains(function)
            || (function >= this->thunk_region && function - this->thunk_region < kernel::thunk_region_size);
    }

    bool driver_manager::impl::blocked_by_memory_integrity(const std::span<const std::byte> data) const
    {
        constexpr uint32_t section_executable = 0x20000000;
        constexpr uint32_t section_writable = 0x80000000;
        constexpr uint32_t page_size = 0x1000;

        const auto read = [&]<typename T>(const size_t offset) {
            T value{};

            if (offset + sizeof(T) <= data.size())
            {
                memcpy(&value, data.data() + offset, sizeof(T));
            }

            return value;
        };

        if (!this->win_emu.has_secure_platform())
        {
            return false;
        }

        const auto headers = read.template operator()<uint32_t>(0x3C);
        const auto section_count = read.template operator()<uint16_t>(headers + 0x6);
        const auto optional_size = read.template operator()<uint16_t>(headers + 0x14);

        if (read.template operator()<uint32_t>(headers + 0x18 + 0x20) < page_size)
        {
            return true;
        }

        const auto sections = headers + 0x18 + optional_size;

        for (size_t i = 0; i < section_count; ++i)
        {
            const auto characteristics = read.template operator()<uint32_t>(sections + i * 0x28 + 0x24);

            if ((characteristics & section_executable) != 0 && (characteristics & section_writable) != 0)
            {
                return true;
            }
        }

        return false;
    }

    bool driver_manager::impl::load_driver_image(
        const std::span<const std::byte> data,
        const std::u16string& service_name,
        const windows_path& module_path,
        std::u16string image_path
    )
    {
        if (!kernel::size_of_image(data))
        {
            this->log().error("Driver %s is not a PE image\n", u16_to_u8(service_name).c_str());
            return false;
        }

        if (this->blocked_by_memory_integrity(data))
        {
            this->log().warn(
                "Driver %s is blocked: with memory integrity no section may be writable and executable\n",
                u16_to_u8(service_name).c_str()
            );

            return false;
        }

        // Drivers are loaded into the kernel half, one after the other. The module mapper maps an image at the base
        // its file prefers, so the driver gets a file that prefers its place.
        const auto base = this->reserve_image_range(kernel::size_of_image(data));
        std::vector<std::byte> image{};
        bool moved_without_relocations = false;

        try
        {
            // A driver that is deployed by a manual mapper rather than by the service control manager often carries
            // no relocation directory at all, because its mapper never consults one. Such an image is still worth
            // running, so the kernel half takes it and says what it had to assume.
            image = kernel::rebase_image(data, base, &moved_without_relocations);
        }
        catch (const std::exception& e)
        {
            this->log().error("Driver %s cannot be loaded: %s\n", u16_to_u8(service_name).c_str(), e.what());
            return false;
        }

        if (moved_without_relocations)
        {
            this->log().warn(
                "Driver %s carries no relocations: mapped at 0x%" PRIx64
                " all the same, which holds only as far as its code is rip-relative\n",
                u16_to_u8(service_name).c_str(),
                base
            );
        }

        const auto* mod = this->win_emu.mod_manager.map_module_from_bytes(
            image, module_path, 0, this->log(), &this->kernel_memory()
        );

        if (!mod)
        {
            return false;
        }

        if (mod->image_base != base)
        {
            this->log().error("Driver %s was not mapped in the kernel half\n", u16_to_u8(service_name).c_str());
            return false;
        }

        if (service_name != u"Wdf01000" && std::ranges::any_of(mod->imported_modules, [](const std::string& module) {
                return to_lower(module) == "wdfldr.sys";
            }))
        {
            this->load_framework();
        }

        std::string unresolved{};

        for (const auto& [thunk, symbol] : mod->imports)
        {
            const auto& module = mod->imported_modules.at(symbol.module_index);
            const auto address = this->resolve_import(module, symbol.name);

            if (this->is_unimplemented(address))
            {
                unresolved += (unresolved.empty() ? "" : ", ") + symbol.name;
            }

            this->write<uint64_t>(thunk, address);
        }

        // The kernel's image loader sets the /GS security cookie; GsDriverEntry fails fast if it still has the
        // linker's default value.
        const auto nt_offset = this->read<uint32_t>(mod->image_base + 0x3C);
        const auto load_config_entry = mod->image_base + nt_offset + 0x18 + 112 + 10 * 8;
        const auto load_config_rva = this->read<uint32_t>(load_config_entry);
        const auto load_config_size = this->read<uint32_t>(load_config_entry + 4);

        if (load_config_rva && load_config_size >= 0x60)
        {
            if (const auto cookie_address = this->read<uint64_t>(mod->image_base + load_config_rva + 0x58))
            {
                constexpr uint64_t default_cookie = 0x00002B992DDFA232ULL;

                const auto mixed = (mod->image_base * 0x9E3779B97F4A7C15ULL)
                    ^ this->read<uint64_t>(kernel::kuser_shared_data + 0x8);

                auto cookie = (mixed ^ (mixed >> 29)) & 0x0000FFFFFFFFFFFFULL;

                if (cookie == default_cookie || cookie == 0)
                {
                    cookie ^= 0x5A5A5A5A5A5AULL;
                }

                this->write<uint64_t>(cookie_address, cookie);
            }
        }

        const auto driver_object = this->allocate_object(kernel::driver_object_layout::size, u"Driver");
        const auto extension = this->allocate(kernel::driver_extension_layout::size);

        this->write<uint16_t>(driver_object + kernel::driver_object_layout::type, kernel::io_type_driver);

        this->write<uint16_t>(
            driver_object + kernel::driver_object_layout::size_field,
            static_cast<uint16_t>(kernel::driver_object_layout::size)
        );

        this->write<uint64_t>(driver_object + kernel::driver_object_layout::driver_start, mod->image_base);

        this->write<uint32_t>(
            driver_object + kernel::driver_object_layout::driver_size, static_cast<uint32_t>(mod->size_of_image)
        );

        this->write<uint64_t>(driver_object + kernel::driver_object_layout::driver_extension, extension);

        this->write_unicode_string(
            driver_object + kernel::driver_object_layout::driver_name, u"\\Driver\\" + service_name
        );

        this->write<uint64_t>(driver_object + kernel::driver_object_layout::driver_init, mod->entry_point);

        for (uint64_t major = 0; major <= kernel::irp_mj_maximum_function; ++major)
        {
            this->write<uint64_t>(
                driver_object + kernel::driver_object_layout::major_function + major * 8, this->invalid_request_routine
            );
        }

        this->write<uint64_t>(extension + kernel::driver_extension_layout::driver_object, driver_object);
        this->write_unicode_string(extension + kernel::driver_extension_layout::service_key_name, service_name);

        driver_record record{};
        record.name = mod->name;
        record.service_name = service_name;
        record.image_path = std::move(image_path);
        record.module = mod;
        record.driver_object = driver_object;

        record.registry_path = this->allocate_unicode_string(
            u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\" + service_name
        );

        this->drivers.push_back(std::move(record));
        this->update_module_list();

        this->log().info(
            "Driver %s mapped at 0x%" PRIx64 " (DRIVER_OBJECT 0x%" PRIx64 ")\n",
            mod->name.c_str(),
            mod->image_base,
            driver_object
        );

        if (!unresolved.empty())
        {
            this->log().info(
                "  imports without an implementation (they return STATUS_NOT_IMPLEMENTED): %s\n", unresolved.c_str()
            );
        }

        return true;
    }

    void driver_manager::impl::load_framework()
    {
        constexpr std::u16string_view service = u"Wdf01000";

        const auto is_framework = [&](const driver_record& driver) {
            return driver.service_name == service;
        };

        if (this->framework_library || std::ranges::any_of(this->drivers, is_framework))
        {
            return;
        }

        // The framework is not emulated: it is the library Windows has, run as the driver it is. The emulation root
        // has to have it. Where it has none, the file there is the emulator's own stand-in, which is no framework.
        std::vector<std::byte> data{};
        const windows_path path{u"C:\\Windows\\System32\\drivers\\Wdf01000.sys"};

        constexpr std::string_view registration = "WdfRegisterLibrary";

        const auto is_library = [&] {
            const std::string_view text{reinterpret_cast<const char*>(data.data()), data.size()};
            return text.find(registration) != std::string_view::npos;
        };

        if (!this->win_emu.file_sys.read_file(path, &data) || !is_library())
        {
            this->log().warn(
                "A driver needs the Windows Driver Frameworks, and the emulation root has no "
                "C:\\Windows\\System32\\drivers\\Wdf01000.sys: it will not start\n"
            );

            return;
        }

        if (!this->load_driver_image(
                data, std::u16string{service}, path, u"\\SystemRoot\\System32\\drivers\\Wdf01000.sys"
            ))
        {
            this->log().warn("The Windows Driver Frameworks library could not be loaded\n");
        }
    }

    driver_manager::impl::driver_record* driver_manager::impl::find_unstarted_dependency(const driver_record& driver)
    {
        if (driver.service_name == u"Wdf01000"
            || !std::ranges::any_of(driver.module->imported_modules, [](const std::string& module) {
                   return to_lower(module) == "wdfldr.sys";
               }))
        {
            return nullptr;
        }

        const auto framework = std::ranges::find_if(this->drivers, [](const driver_record& candidate) {
            return candidate.service_name == u"Wdf01000" && !candidate.entry_called;
        });

        return framework == this->drivers.end() ? nullptr : &*framework;
    }

    uint64_t driver_manager::impl::reserve_image_range(const size_t size)
    {
        // The modules of the list have their place, and what is reserved goes around it.
        constexpr auto listed_end = kernel_space::listed_driver_base + kernel_space::listed_driver_reserve;

        const auto length = align_up_to(std::max<uint64_t>(size, 1), 0x10000) + 0x10000;
        const auto end = this->next_driver_image + length;

        if (end > kernel_space::listed_driver_base && this->next_driver_image < listed_end)
        {
            this->next_driver_image = listed_end;
        }

        const auto base = this->next_driver_image;

        this->next_driver_image += length;

        return base;
    }

    namespace
    {
        constexpr uint64_t kernel_stack_bytes = kernel_space::stack_slack + kernel_space::stack_size;
    }

    uint64_t driver_manager::impl::kernel_stack_top(const uint32_t thread_id)
    {
        if (const auto entry = this->kernel_stacks.find(thread_id); entry != this->kernel_stacks.end())
        {
            return entry->second;
        }

        uint64_t top{};

        if (this->dead_kernel_stacks.empty())
        {
            top = this->map_kernel_stack();
        }
        else
        {
            top = this->dead_kernel_stacks.back();
            this->dead_kernel_stacks.pop_back();
        }

        this->kernel_stacks.emplace(thread_id, top);

        return top;
    }

    uint64_t driver_manager::impl::map_kernel_stack()
    {
        const auto top = this->reserve_kernel_stack();

        if (!this->kernel_memory().allocate_memory(
                top - kernel_stack_bytes, static_cast<size_t>(kernel_stack_bytes), memory_permission::read_write
            ))
        {
            throw std::runtime_error("Failed to allocate a kernel stack");
        }

        return top;
    }

    uint64_t driver_manager::impl::reserve_kernel_stack()
    {
        const auto base = this->next_stack;

        this->next_stack += kernel_space::stack_stride;

        return base + kernel_stack_bytes;
    }

    void driver_manager::impl::release_kernel_stack(const uint32_t thread_id)
    {
        if (const auto entry = this->kernel_stacks.find(thread_id); entry != this->kernel_stacks.end())
        {
            this->dead_kernel_stacks.push_back(entry->second);
            this->kernel_stacks.erase(entry);
        }
    }

    // A system thread begins in the kernel, at the stub that runs its job. It never runs the thread start of ntdll,
    // which waits for the loader of the process: a driver that waits in DriverEntry for the thread it created would
    // wait for a thread that waits for the driver to return.
    void driver_manager::impl::start_in_kernel(emulator_thread& thread, const uint64_t job)
    {
        auto& cpu = this->win_emu.vcpu(0).cpu;
        const auto caller_registers = cpu.save_registers();
        const auto restore_caller = utils::finally([&] { cpu.restore_registers(caller_registers); });

        thread.restore(cpu, this->win_emu.process.gdt_base);
        thread.setup_if_necessary(cpu, this->win_emu.process);

        auto& x64 = dynamic_cast<x86_64_cpu&>(cpu);
        x64.reg<uint16_t>(x86_register::cs, kernel::kernel_code_selector);
        x64.reg<uint16_t>(x86_register::ss, kernel::kernel_stack_selector);
        x64.reg(x86_register::rcx, job);
        x64.reg(x86_register::rip, this->system_thread_stub);

        thread.save(cpu);
    }

    void driver_manager::impl::leave_system_thread(vcpu_context& vcpu)
    {
        auto& thread = vcpu.thread();
        this->win_emu.process.terminate_thread(this->win_emu, thread, STATUS_SUCCESS);
        this->refresh_cid_table();
        this->system_threads.erase(thread.id);
        this->win_emu.yield_thread(vcpu);
    }

    bool driver_manager::impl::in_kernel(const uint32_t thread_id) const
    {
        const auto entry = this->frames.find(thread_id);
        return entry != this->frames.end() && !entry->second.empty();
    }

    uint8_t driver_manager::impl::previous_mode(const uint32_t thread_id) const
    {
        const auto entry = this->frames.find(thread_id);

        if (entry == this->frames.end() || entry->second.empty())
        {
            return 1;
        }

        return entry->second.front().previous_mode;
    }

    void driver_manager::impl::resume_at(x86_64_cpu& cpu, const uint64_t address)
    {
        // The backend skips the syscall instruction after a trap, so land just before the target.
        cpu.reg(x86_register::rip, address - system_call_length);
    }

    void driver_manager::impl::call(
        vcpu_context& vcpu,
        const uint64_t function,
        const std::span<const uint64_t> arguments,
        const uint64_t resume_address,
        return_handler on_return,
        const bool trap_level,
        const uint8_t previous_mode
    )
    {
        auto& cpu = vcpu.x64_cpu();
        auto& thread = vcpu.thread();
        const auto thread_id = thread.id;
        auto& stack = this->frames[thread_id];

        frame entry{};
        entry.registers = cpu.save_registers();
        entry.outermost = stack.empty();
        entry.resume_address = resume_address;
        entry.previous_mode = stack.empty() ? previous_mode : stack.front().previous_mode;
        entry.previous_ip = thread.previous_ip;
        entry.current_ip = thread.current_ip;
        entry.on_return = std::move(on_return);

        const auto teb = thread.teb64->value();
        auto top = cpu.reg(x86_register::rsp) - 0x80;
        const auto thread_object = this->thread_object(thread_id);

        if (entry.outermost)
        {
            // The thread moves to its kernel stack. The TEB gets that stack's bounds for as long as the thread is
            // in the kernel, because exception dispatch only accepts frames within the bounds it finds there.
            const auto stack_top = this->kernel_stack_top(thread_id);

            entry.saved_stack_base = this->read<uint64_t>(teb + kernel::teb_layout::stack_base);
            entry.saved_stack_limit = this->read<uint64_t>(teb + kernel::teb_layout::stack_limit);
            this->write<uint64_t>(teb + kernel::teb_layout::stack_base, stack_top);
            this->write<uint64_t>(teb + kernel::teb_layout::stack_limit, stack_top - kernel_space::stack_size);
            top = stack_top - 0x100;

            this->enter_processor(vcpu, cpu.reg(x86_register::rsp));

            // What a driver reads without asking: the threads as they are now, and where this one came from
            // (KTHREAD.PreviousMode).
            this->refresh_cid_table();
            this->write<uint8_t>(thread_object + kernel::ethread_layout::previous_mode, entry.previous_mode);
        }

        // A nested call runs below the caller's frame, on the same kernel stack.
        const size_t stack_arguments = arguments.size() > 4 ? arguments.size() - 4 : 0;
        const auto rsp = (top & ~uint64_t{15}) - align_up_to(0x20 + stack_arguments * 8, 16) - 8;

        this->write<uint64_t>(rsp, this->kernel_return_stub);

        for (size_t i = 0; i < stack_arguments; ++i)
        {
            this->write<uint64_t>(rsp + 0x28 + i * 8, arguments[4 + i]);
        }

        constexpr std::array argument_registers{
            x86_register::rcx,
            x86_register::rdx,
            x86_register::r8,
            x86_register::r9,
        };

        for (size_t i = 0; i < argument_registers.size(); ++i)
        {
            cpu.reg(argument_registers[i], i < arguments.size() ? arguments[i] : 0);
        }

        // Kernel code runs in ring 0 with the selectors of the Windows kernel. The saved registers bring the thread
        // back to ring 3 when the call returns.
        cpu.reg<uint16_t>(x86_register::cs, kernel::kernel_code_selector);
        cpu.reg<uint16_t>(x86_register::ss, kernel::kernel_stack_selector);

        cpu.reg(x86_register::rsp, rsp);

        stack.push_back(std::move(entry));
        cpu.reg(x86_register::rip, trap_level ? function - 2 : function);
    }

    void driver_manager::impl::on_kernel_return(vcpu_context& vcpu)
    {
        auto& cpu = vcpu.x64_cpu();
        const auto thread_id = vcpu.thread().id;
        const auto stack_entry = this->frames.find(thread_id);

        if (stack_entry == this->frames.end() || stack_entry->second.empty())
        {
            this->log().error("Kernel return without a kernel call on thread %u\n", thread_id);
            this->win_emu.record_stop(stop_reason::syscall_exception, "Unexpected kernel return");
            this->win_emu.stop();

            return;
        }

        auto& stack = stack_entry->second;
        const auto result = cpu.reg(x86_register::r10);
        auto entry = std::move(stack.back());

        stack.pop_back();

        // The level the processor runs at is not a routine's to give back by returning: one that raised it - the
        // routine of a queue that takes the queue's lock, say - leaves it raised for its caller in the kernel. A
        // thread that leaves the kernel is at the level it came in at.
        const auto level = cpu.reg(x86_register::cr8);

        cpu.restore_registers(entry.registers);

        const auto left_at = cpu.read_instruction_pointer();
        const auto service_number = cpu.reg<uint32_t>(x86_register::eax);
        const auto comes_from_program = entry.outermost && (cpu.reg<uint16_t>(x86_register::cs) & 3) == 3;

        if (!entry.outermost)
        {
            cpu.reg(x86_register::cr8, level);
        }

        if (entry.outermost)
        {
            const auto teb = vcpu.thread().teb64->value();
            this->write<uint64_t>(teb + kernel::teb_layout::stack_base, entry.saved_stack_base);
            this->write<uint64_t>(teb + kernel::teb_layout::stack_limit, entry.saved_stack_limit);
        }

        auto& thread = vcpu.thread();
        thread.previous_ip = entry.previous_ip;
        thread.current_ip = entry.current_ip;

        const auto depth = stack.size();

        this->resume_override.reset();

        if (entry.on_return)
        {
            entry.on_return(vcpu, result);
        }

        if (stack.size() == depth)
        {
            const auto resume_address = this->resume_override.value_or(entry.resume_address);
            resume_at(cpu, resume_address);

            // The program goes on behind a system call that the driver had a part in.
            if (comes_from_program && resume_address == left_at + system_call_length)
            {
                user_mode_return::take_special_apcs(this->win_emu, vcpu);
                user_mode_return::finish_system_call(vcpu, resume_address, service_number);
                user_mode_return::instrument_return(this->win_emu, vcpu);
            }
        }

        this->resume_override.reset();
    }

    handle driver_manager::impl::queue_system_job(
        std::vector<call_request> calls,
        const uint64_t start,
        const bool of_program
    )
    {
        const auto job = this->next_job++;
        this->system_jobs.emplace(job, std::move(calls));

        const auto thread_handle = this->win_emu.process.create_thread(
            this->win_emu.memory, this->system_thread_stub, job, 0x100000, 0
        );

        if (auto* thread = this->win_emu.process.threads.get(thread_handle))
        {
            this->system_threads.emplace(
                thread->id, system_thread{.job = job, .start = start, .of_program = of_program}
            );

            this->kernel_threads.insert(thread->id);
            this->start_in_kernel(*thread, job);

            // The thread is in the lists of its process and in the table of ids before its creator goes on.
            this->refresh_cid_table();
        }

        return thread_handle;
    }

    void driver_manager::impl::on_system_thread(vcpu_context& vcpu)
    {
        auto& cpu = vcpu.x64_cpu();
        const auto job = cpu.reg(x86_register::r10);
        const auto resume = cpu.read_instruction_pointer() + 2;

        this->run_job_step(vcpu, job, 0, resume);
    }

    void driver_manager::impl::run_job_step(
        vcpu_context& vcpu,
        const uint64_t job,
        const size_t index,
        const uint64_t resume_address
    )
    {
        const auto entry = this->system_jobs.find(job);

        if (entry == this->system_jobs.end() || index >= entry->second.size())
        {
            this->system_jobs.erase(job);
            this->leave_system_thread(vcpu);

            return;
        }

        const auto [function, arguments] = entry->second[index].prepare();

        if (!function)
        {
            this->run_job_step(vcpu, job, index + 1, resume_address);
            return;
        }

        this->call(
            vcpu,
            function,
            arguments,
            resume_address,
            [this, job, index, resume_address](vcpu_context& current, const uint64_t result) {
                if (const auto job_entry = this->system_jobs.find(job);
                    job_entry != this->system_jobs.end() && job_entry->second[index].after)
                {
                    job_entry->second[index].after(current, result);
                }

                this->run_job_step(current, job, index + 1, resume_address);
            },
            true,
            0
        );
    }

    bool driver_manager::impl::start_driver_entry(
        vcpu_context& vcpu,
        driver_record& driver,
        const uint64_t resume_address,
        const bool trap_level
    )
    {
        driver.entry_called = true;

        const auto index = static_cast<size_t>(&driver - this->drivers.data());
        const auto* mod = driver.module;

        const auto finish = [this, index, resume_address](vcpu_context& current, const uint64_t result) {
            auto& record = this->drivers[index];
            const auto status = static_cast<int32_t>(result);

            record.entry_status = status;

            (kernel::nt_success(status)
                 ? this->log().info(
                       "DriverEntry of %s returned 0x%08X\n", record.name.c_str(), static_cast<uint32_t>(status)
                   )
                 : this->log().warn(
                       "DriverEntry of %s failed: 0x%08X\n", record.name.c_str(), static_cast<uint32_t>(status)
                   ));

            if (kernel::nt_success(status))
            {
                // DRIVER_OBJECT.Flags: the driver is initialized, and a driver that takes no devices from the plug and
                // play manager is what Windows calls a legacy driver.
                constexpr uint32_t drvo_legacy_driver = 0x2;
                constexpr uint32_t drvo_initialized = 0x10;

                const auto flags_address = record.driver_object + kernel::driver_object_layout::flags;

                const auto extension = this->read<uint64_t>(
                    record.driver_object + kernel::driver_object_layout::driver_extension
                );

                const auto add_device = extension
                    ? this->read<uint64_t>(extension + kernel::driver_extension_layout::add_device)
                    : 0;

                this->write<uint32_t>(
                    flags_address,
                    this->read<uint32_t>(flags_address) | drvo_initialized | (add_device ? 0 : drvo_legacy_driver)
                );
            }

            const auto initialized = [this, index, status](vcpu_context& later) {
                if (index < this->drivers.size() && this->drivers[index].on_initialized)
                {
                    std::exchange(this->drivers[index].on_initialized, {})(later, status);
                }
            };

            // A driver that waits to be handed a device is handed one, and the device is started.
            if (kernel::nt_success(status) && this->start_device_for(current, index, resume_address, initialized))
            {
                return;
            }

            initialized(current);
        };

        if (!mod->entry_point)
        {
            this->log().error("Driver %s has no entry point\n", driver.name.c_str());
            driver.entry_status = kernel::status_invalid_image_format;

            return false;
        }

        const std::array entry_arguments{driver.driver_object, driver.registry_path};

        const auto run_entry = [this, entry = mod->entry_point, entry_arguments, resume_address, finish](
                                   vcpu_context& current, const bool at_trap
                               ) {
            this->call(current, entry, entry_arguments, resume_address, finish, at_trap, 0);
        };

        // Register the driver's unwind data with ntdll first, so exceptions raised in it can reach its handlers.
        const auto nt_offset = this->read<uint32_t>(mod->image_base + 0x3C);
        const auto exception_directory = mod->image_base + nt_offset + 0x18 + 112 + 3 * 8;
        const auto pdata_rva = this->read<uint32_t>(exception_directory);
        const auto pdata_size = this->read<uint32_t>(exception_directory + 4);
        const auto add_function_table = this->find_ntdll_export("RtlAddFunctionTable");

        const auto register_driver = [this,
                                      add_function_table,
                                      table = mod->image_base + pdata_rva,
                                      count = uint64_t{pdata_size / 12},
                                      base = mod->image_base,
                                      resume_address,
                                      run_entry](vcpu_context& current, const bool at_trap) {
            if (count && table != base && add_function_table)
            {
                const std::array table_arguments{table, count, base};

                this->call(
                    current,
                    add_function_table,
                    table_arguments,
                    resume_address,
                    [run_entry](vcpu_context& next, uint64_t) { run_entry(next, true); },
                    at_trap,
                    0
                );
            }
            else
            {
                run_entry(current, at_trap);
            }
        };

        // The kernel's own unwind data goes first, once: the code of the root's kernel that runs raises exceptions
        // that unwind through its frames.
        if (this->real_kernel && !this->real_kernel->function_table_added && this->real_kernel->function_count
            && add_function_table)
        {
            this->real_kernel->function_table_added = true;

            const std::array table_arguments{
                this->ntoskrnl->image_base + this->real_kernel->function_table_rva,
                uint64_t{this->real_kernel->function_count},
                this->ntoskrnl->image_base,
            };

            this->call(
                vcpu,
                add_function_table,
                table_arguments,
                resume_address,
                [register_driver](vcpu_context& current, uint64_t) { register_driver(current, true); },
                trap_level,
                0
            );
        }
        else
        {
            register_driver(vcpu, trap_level);
        }

        return true;
    }

    uint64_t driver_manager::impl::create_irp(const uint8_t stack_count)
    {
        const auto count = std::max<uint8_t>(stack_count, 1);
        const auto size = kernel::irp_layout::size + count * kernel::io_stack_location_layout::size;
        const auto irp = this->allocate(size);

        this->write<uint16_t>(irp + kernel::irp_layout::type, kernel::io_type_irp);
        this->write<uint16_t>(irp + kernel::irp_layout::size_field, static_cast<uint16_t>(size));
        this->write<uint8_t>(irp + kernel::irp_layout::stack_count, count);
        this->write<uint8_t>(irp + kernel::irp_layout::current_location, static_cast<uint8_t>(count + 1));

        this->write<uint64_t>(
            irp + kernel::irp_layout::current_stack_location,
            irp + kernel::irp_layout::size + count * kernel::io_stack_location_layout::size
        );

        this->write<uint64_t>(irp + kernel::irp_layout::thread_list_entry, irp + kernel::irp_layout::thread_list_entry);

        this->write<uint64_t>(
            irp + kernel::irp_layout::thread_list_entry + 8, irp + kernel::irp_layout::thread_list_entry
        );

        return irp;
    }

    void driver_manager::impl::free_irp(const uint64_t irp)
    {
        this->completed_irps.erase(irp);
        this->pending_irps.erase(irp);
        this->built_irps.erase(irp);

        if (!this->win_emu.process.waiting_file_locks.empty())
        {
            byte_range_locks::withdraw(this->win_emu.process, [irp](const waiting_file_lock& waiting) {
                return waiting.irp == irp;
            });
        }

        this->free(irp);
    }

    uint64_t driver_manager::impl::next_stack_location(const uint64_t irp) const
    {
        return this->read<uint64_t>(irp + kernel::irp_layout::current_stack_location)
            - kernel::io_stack_location_layout::size;
    }

    uint64_t driver_manager::impl::attached_top(uint64_t device) const
    {
        for (size_t depth = 0; device && depth < 64; ++depth)
        {
            const auto attached = this->read<uint64_t>(device + kernel::device_object_layout::attached_device);

            if (!attached)
            {
                break;
            }

            device = attached;
        }

        return device;
    }

    uint64_t driver_manager::impl::create_file_object(const uint64_t device, const std::u16string_view file_name)
    {
        const auto file_object = this->allocate_object(kernel::file_object_layout::size, u"File");
        this->initialize_file_object(file_object, device, file_name, 0);

        return file_object;
    }

    void driver_manager::impl::free_file_object(const uint64_t file_object)
    {
        if (const auto name = this->read<uint64_t>(
                file_object + kernel::file_object_layout::file_name + kernel::unicode_string_layout::buffer
            ))
        {
            this->free(name);
        }

        this->free(file_object);
    }

    uint64_t driver_manager::impl::enter_next_stack_location(const uint64_t device, const uint64_t irp)
    {
        const auto location = this->read<int8_t>(irp + kernel::irp_layout::current_location);

        if (location <= 1)
        {
            throw std::runtime_error("IRP has no stack location left (NO_MORE_IRP_STACK_LOCATIONS)");
        }

        const auto stack = this->next_stack_location(irp);

        this->write<int8_t>(irp + kernel::irp_layout::current_location, static_cast<int8_t>(location - 1));
        this->write<uint64_t>(irp + kernel::irp_layout::current_stack_location, stack);
        this->write<uint64_t>(stack + kernel::io_stack_location_layout::device_object, device);

        const auto major = this->read<uint8_t>(stack + kernel::io_stack_location_layout::major_function);
        const auto driver_object = this->read<uint64_t>(device + kernel::device_object_layout::driver_object);

        const auto routine = this->read<uint64_t>(
            driver_object + kernel::driver_object_layout::major_function + uint64_t{major} * 8
        );

        return routine ? routine : this->invalid_request_routine;
    }

    void driver_manager::impl::send_irp(
        vcpu_context& vcpu,
        const uint64_t device,
        const uint64_t irp,
        const uint64_t resume_address,
        irp_handler completed,
        const bool trap_level,
        const uint8_t previous_mode
    )
    {
        const auto routine = this->enter_next_stack_location(device, irp);
        const std::array arguments{device, irp};

        this->call(
            vcpu,
            routine,
            arguments,
            resume_address,
            [this, irp, completed = std::move(completed)](vcpu_context& current, const uint64_t result) {
                const auto status = static_cast<int32_t>(result);
                const bool was_completed = this->completed_irps.erase(irp) > 0;

                if (status == kernel::status_pending && !was_completed)
                {
                    this->pending_irps.emplace(irp, completed);
                    completed(current, kernel::status_pending, false);

                    return;
                }

                // A driver may mark a request pending, complete it before its dispatch routine returns, and return
                // STATUS_PENDING all the same - the driver frameworks do so for every open. The request is done, and
                // its status is the one it was completed with.
                completed(
                    current,
                    status == kernel::status_pending ? this->read<int32_t>(irp + kernel::irp_layout::io_status)
                                                     : status,
                    false
                );
            },
            trap_level,
            previous_mode
        );
    }

    bool driver_manager::impl::cancel_irp(
        vcpu_context& vcpu,
        const uint64_t irp,
        const uint64_t resume_address,
        return_handler on_return,
        const bool trap_level,
        const uint8_t previous_mode
    )
    {
        constexpr uint64_t dispatch_level = 2;

        this->write<uint8_t>(irp + kernel::irp_layout::cancel, 1);

        const auto routine = this->read<uint64_t>(irp + kernel::irp_layout::cancel_routine);

        if (!routine)
        {
            return false;
        }

        auto& cpu = vcpu.x64_cpu();
        const auto level = cpu.reg(x86_register::cr8) & 0xF;

        this->write<uint64_t>(irp + kernel::irp_layout::cancel_routine, 0);
        this->write<uint8_t>(irp + kernel::irp_layout::cancel_irql, static_cast<uint8_t>(level));

        const auto stack = this->read<uint64_t>(irp + kernel::irp_layout::current_stack_location);
        const std::array arguments{this->read<uint64_t>(stack + kernel::io_stack_location_layout::device_object), irp};

        this->call(
            vcpu,
            routine,
            arguments,
            resume_address,
            [this, level, on_return = std::move(on_return)](vcpu_context& current, const uint64_t result) {
                // Windows stops, with bug check 0x11B, when the routine comes back with the cancel spin lock still
                // held.
                auto& processor = current.x64_cpu();

                if (level != dispatch_level && (processor.reg(x86_register::cr8) & 0xF) == dispatch_level)
                {
                    this->log().warn("A cancel routine returned without releasing the cancel spin lock\n");
                    processor.reg(x86_register::cr8, level);
                }

                if (on_return)
                {
                    on_return(current, result);
                }
            },
            trap_level,
            previous_mode
        );

        // Raised once the call has kept the level before, which is the one a thread goes back to when this is where
        // it entered the kernel.
        cpu.reg(x86_register::cr8, dispatch_level);

        return true;
    }

    bool driver_manager::impl::complete_irp(
        vcpu_context& vcpu,
        const uint64_t irp,
        const uint64_t resume_address,
        const std::function<void(vcpu_context&)>& finished
    )
    {
        constexpr uint8_t pending_returned = 0x01;
        constexpr uint8_t invoke_on_cancel = 0x20;
        constexpr uint8_t invoke_on_success = 0x40;
        constexpr uint8_t invoke_on_error = 0x80;

        const auto stack_count = this->read<int8_t>(irp + kernel::irp_layout::stack_count);

        for (;;)
        {
            const auto location = this->read<int8_t>(irp + kernel::irp_layout::current_location);

            if (location > stack_count)
            {
                break;
            }

            // The request moves back to the location of the driver above before that driver's routine runs.
            const auto stack = this->read<uint64_t>(irp + kernel::irp_layout::current_stack_location);
            const auto upper = stack + kernel::io_stack_location_layout::size;

            this->write<int8_t>(irp + kernel::irp_layout::current_location, static_cast<int8_t>(location + 1));
            this->write<uint64_t>(irp + kernel::irp_layout::current_stack_location, upper);

            const auto control = this->read<uint8_t>(stack + kernel::io_stack_location_layout::control);
            const auto routine = this->read<uint64_t>(stack + kernel::io_stack_location_layout::completion_routine);
            const auto context = this->read<uint64_t>(stack + kernel::io_stack_location_layout::context);
            const auto was_pending = (control & pending_returned) != 0;

            this->write<uint8_t>(irp + kernel::irp_layout::pending_returned, was_pending ? 1 : 0);

            const auto status = this->read<int32_t>(irp + kernel::irp_layout::io_status);
            const auto cancelled = this->read<uint8_t>(irp + kernel::irp_layout::cancel) != 0;

            const auto invoke = routine != 0
                && ((kernel::nt_success(status) && (control & invoke_on_success) != 0)
                    || (!kernel::nt_success(status) && (control & invoke_on_error) != 0)
                    || (cancelled && (control & invoke_on_cancel) != 0));

            const auto has_upper = location + 1 <= stack_count;

            this->write<uint64_t>(stack + kernel::io_stack_location_layout::completion_routine, 0);
            this->write<uint64_t>(stack + kernel::io_stack_location_layout::context, 0);
            this->write<uint8_t>(stack + kernel::io_stack_location_layout::control, 0);

            if (!invoke)
            {
                if (was_pending && has_upper)
                {
                    const auto upper_control = this->read<uint8_t>(upper + kernel::io_stack_location_layout::control);

                    this->write<uint8_t>(
                        upper + kernel::io_stack_location_layout::control, upper_control | pending_returned
                    );
                }

                continue;
            }

            const auto device = has_upper
                ? this->read<uint64_t>(upper + kernel::io_stack_location_layout::device_object)
                : 0;

            const std::array arguments{device, irp, context};

            this->call(
                vcpu,
                routine,
                arguments,
                resume_address,
                [this, irp, resume_address, finished](vcpu_context& current, const uint64_t result) {
                    // A routine that answers STATUS_MORE_PROCESSING_REQUIRED keeps the request; its driver completes
                    // or frees it later.
                    if (static_cast<int32_t>(result) == kernel::status_more_processing_required
                        || this->complete_irp(current, irp, resume_address, finished))
                    {
                        if (finished)
                        {
                            finished(current);
                        }
                    }
                },
                true
            );

            return false;
        }

        this->finish_irp(vcpu, irp);

        return true;
    }

    void driver_manager::impl::finish_irp(vcpu_context& vcpu, const uint64_t irp)
    {
        if (const auto pending = this->pending_irps.find(irp); pending != this->pending_irps.end())
        {
            auto handler = std::move(pending->second);

            this->pending_irps.erase(pending);
            handler(vcpu, this->read<int32_t>(irp + kernel::irp_layout::io_status), true);

            return;
        }

        if (this->built_irps.contains(irp))
        {
            this->finish_built_irp(irp);
            return;
        }

        this->completed_irps.insert(irp);
    }

    // The last step of completing a request the I/O manager built for a driver, which Windows does in the context of
    // the thread that asked: the answer goes to the caller's buffer, the status to the caller's block, the caller's
    // event is signaled, and the request and what the manager allocated for it are freed.
    void driver_manager::impl::finish_built_irp(const uint64_t irp)
    {
        const auto flags = this->read<uint32_t>(irp + kernel::irp_layout::flags);
        const auto status = this->read<int32_t>(irp + kernel::irp_layout::io_status);
        const auto information = this->read<uint64_t>(irp + kernel::irp_layout::io_status_information);
        const auto system_buffer = this->read<uint64_t>(irp + kernel::irp_layout::system_buffer);
        const auto user_buffer = this->read<uint64_t>(irp + kernel::irp_layout::user_buffer);

        // A request that failed before anyone had to wait for it reports through the status its sender got back from
        // IoCallDriver, and nothing else of it is delivered.
        const auto failed = static_cast<uint32_t>(status) >= 0xC0000000;

        if (!failed || this->read<uint8_t>(irp + kernel::irp_layout::pending_returned) != 0)
        {
            const auto block = this->pool_blocks.find(system_buffer);

            if (!failed && (flags & kernel::irp_buffered_io) != 0 && (flags & kernel::irp_input_operation) != 0
                && user_buffer && block != this->pool_blocks.end())
            {
                const auto size = static_cast<size_t>(std::min<uint64_t>(information, block->second));
                const auto answer = this->win_emu.memory.read_memory(system_buffer, size);

                this->win_emu.memory.write_memory(user_buffer, answer.data(), answer.size());
            }

            if (const auto status_block = this->read<uint64_t>(irp + kernel::irp_layout::user_iosb))
            {
                const auto io_status = this->win_emu.memory.read_memory(irp + kernel::irp_layout::io_status, 16);
                this->win_emu.memory.write_memory(status_block, io_status.data(), io_status.size());
            }

            if (const auto event = this->read<uint64_t>(irp + kernel::irp_layout::user_event))
            {
                this->write<int32_t>(event + kernel::dispatcher_header_layout::signal_state, 1);
            }
        }

        if ((flags & kernel::irp_deallocate_buffer) != 0)
        {
            this->free(system_buffer);
        }

        for (auto mdl = this->read<uint64_t>(irp + kernel::irp_layout::mdl_address); mdl;)
        {
            const auto next = this->read<uint64_t>(mdl + kernel::mdl_layout::next);

            this->free(mdl);
            mdl = next;
        }

        this->free_irp(irp);
    }

    std::u16string driver_manager::impl::normalize_link(const std::u16string_view name)
    {
        auto link = to_lower(name);

        for (const std::u16string_view prefix : {u"\\dosdevices\\", u"\\global??\\"})
        {
            if (link.starts_with(prefix))
            {
                link = u"\\??\\" + link.substr(prefix.size());
                break;
            }
        }

        // \??\Global is the directory of the global names itself, whatever the session.
        constexpr std::u16string_view global = u"\\??\\global\\";

        while (link.starts_with(global))
        {
            link = u"\\??\\" + link.substr(global.size());
        }

        return link;
    }

    std::optional<std::pair<uint64_t, std::u16string>> driver_manager::impl::resolve_device_path(
        const std::u16string_view path
    ) const
    {
        const auto lower = to_lower(path);

        const auto split = [&](const size_t start) {
            const auto end = lower.find(u'\\', start);

            return end == std::u16string::npos ? std::pair{lower.size(), std::u16string{}}
                                               : std::pair{end, std::u16string(path.substr(end))};
        };

        std::u16string device_name{};
        std::u16string remainder{};

        for (const std::u16string_view prefix : {u"\\??\\", u"\\dosdevices\\", u"\\global??\\"})
        {
            if (!lower.starts_with(prefix))
            {
                continue;
            }

            const auto [end, rest] = split(prefix.size());
            const auto link = this->symbolic_links.find(u"\\??\\" + lower.substr(prefix.size(), end - prefix.size()));

            if (link == this->symbolic_links.end())
            {
                return std::nullopt;
            }

            device_name = to_lower(link->second);
            remainder = rest;
            break;
        }

        if (device_name.empty())
        {
            constexpr std::u16string_view device_prefix = u"\\device\\";

            if (!lower.starts_with(device_prefix))
            {
                return std::nullopt;
            }

            const auto [end, rest] = split(device_prefix.size());
            device_name = lower.substr(0, end);
            remainder = rest;
        }

        const auto device = this->devices_by_name.find(device_name);

        if (device == this->devices_by_name.end())
        {
            return std::nullopt;
        }

        return std::pair{device->second, std::move(remainder)};
    }

    driver_manager::driver_manager(windows_emulator& win_emu)
        : impl_(std::make_unique<impl>(win_emu))
    {
    }

    driver_manager::~driver_manager() = default;

    void driver_manager::add_driver(std::filesystem::path host_path)
    {
        this->impl_->pending_paths.push_back(std::move(host_path));
    }

    bool driver_manager::has_drivers() const
    {
        return !this->impl_->drivers.empty() || !this->impl_->pending_paths.empty();
    }

    std::vector<driver_manager::driver_info> driver_manager::drivers() const
    {
        std::vector<driver_info> result{};

        for (const auto& driver : this->impl_->drivers)
        {
            result.push_back(
                driver_info{
                    .name = driver.name,
                    .path = u16_to_u8(driver.image_path),
                    .image_base = driver.module ? driver.module->image_base : 0,
                    .image_size = driver.module ? driver.module->size_of_image : 0,
                    .driver_object = driver.driver_object,
                    .entry_called = driver.entry_called,
                    .entry_status = driver.entry_status,
                }
            );
        }

        return result;
    }

    void driver_manager::setup()
    {
        const scoped_kernel_access kernel_access{this->impl_->win_emu.memory, true};

        this->impl_->setup();
    }

    bool driver_manager::is_kernel_trap(const uint32_t raw_syscall_id, const uint64_t address) const
    {
        const auto& k = *this->impl_;

        if (!k.is_setup || (raw_syscall_id & kernel::trap_mask) != kernel::trap_base)
        {
            return false;
        }

        const auto within = [&](const auto& entry) {
            const auto* image = entry.second;
            return image && address >= image->image_base && address - image->image_base < image->size_of_image;
        };

        return std::ranges::any_of(k.system_modules, within)
            || (address >= k.thunk_region && address - k.thunk_region < kernel::thunk_region_size)
            || (k.routine_stub_region && address >= k.routine_stub_region
                && address - k.routine_stub_region < kernel::routine_stub_region_size);
    }

    uint32_t driver_manager::kernel_image_size() const
    {
        const auto& k = *this->impl_;
        return k.ntoskrnl ? static_cast<uint32_t>(k.ntoskrnl->size_of_image) : this->kernel_image_identity().size;
    }

    system_population::image_identity driver_manager::kernel_image_identity() const
    {
        auto& k = *this->impl_;

        if (!k.kernel_identity)
        {
            const auto file = kernel::root_kernel_file(k.win_emu.file_sys, k.win_emu.version.get_system_root());
            const auto identity = file ? kernel::read_image_identity(*file) : std::nullopt;

            k.kernel_identity = identity.value_or(system_population::built_kernel_identity);
        }

        return *k.kernel_identity;
    }

    void driver_manager::dispatch_trap(vcpu_context& vcpu, const uint32_t raw_syscall_id)
    {
        auto& k = *this->impl_;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};
        auto& cpu = vcpu.x64_cpu();

        if (raw_syscall_id == kernel::trap_kernel_return)
        {
            k.on_kernel_return(vcpu);
            return;
        }

        if (raw_syscall_id == kernel::trap_system_thread)
        {
            k.on_system_thread(vcpu);
            return;
        }

        const auto caller = k.read<uint64_t>(cpu.reg(x86_register::rsp));

        if (raw_syscall_id >= kernel::trap_thunk_first)
        {
            const auto index = raw_syscall_id - kernel::trap_thunk_first;
            const auto& name = index < k.thunk_names.size() ? k.thunk_names[index] : std::string{"<unknown>"};

            if (k.reported_thunks.insert(name).second)
            {
                k.log().warn(
                    "Unimplemented kernel API %s called from 0x%" PRIx64 " (returning STATUS_NOT_IMPLEMENTED)\n",
                    name.c_str(),
                    caller
                );
            }

            cpu.reg(x86_register::rax, static_cast<uint64_t>(static_cast<uint32_t>(kernel::status_not_implemented)));

            return;
        }

        const auto index = raw_syscall_id - kernel::trap_api_first;

        if (index >= k.api_by_index.size())
        {
            k.log().error("Unknown kernel trap 0x%X\n", raw_syscall_id);
            this->impl_->win_emu.record_stop(stop_reason::unknown_syscall, "Unknown kernel trap");
            this->impl_->win_emu.stop();

            return;
        }

        kernel::api_call call{
            .kernel = k,
            .win_emu = k.win_emu,
            .vcpu = vcpu,
            .cpu = cpu,
            .trap_address = cpu.read_instruction_pointer(),
        };

        kernel::fire_due_timers(k);

        // A call that waits runs again each time its thread gets a turn: it is one call, and is named once.
        const auto thread_id = vcpu.thread().id;

        const impl::waiting_call attempt{
            .trap_address = call.trap_address,
            .stack_pointer = cpu.reg(x86_register::rsp),
        };

        const auto waiting = k.waiting_calls.find(thread_id);

        if (waiting == k.waiting_calls.end() || waiting->second != attempt)
        {
            k.log().log("Kernel API %s called from 0x%" PRIx64 "\n", k.api_names[index].c_str(), caller);
        }

        k.waiting_calls.erase(thread_id);

        uint64_t result{};

        try
        {
            result = k.api_by_index[index](call);
        }
        catch (const std::exception& e)
        {
            k.log().error("Kernel API %s failed: %s\n", k.api_names[index].c_str(), e.what());
            k.win_emu.record_stop(stop_reason::syscall_exception, k.api_names[index] + ": " + e.what());
            k.win_emu.stop();

            return;
        }

        // What the call changed of the threads is there before the driver goes on: the caller waits, or does no more.
        // A wait that only goes on has changed nothing, and it is tried again very often.
        const impl::kernel_wait wait{
            .reason = call.wait_reason,
            .mode = call.wait_mode,
            .alertable = call.wait_alertable,
        };

        const auto begun = k.kernel_waits.find(thread_id);

        if (!call.retry || begun == k.kernel_waits.end() || begun->second != wait)
        {
            if (call.retry)
            {
                k.kernel_waits.insert_or_assign(thread_id, wait);
            }
            else if (begun != k.kernel_waits.end())
            {
                k.kernel_waits.erase(begun);
            }

            k.refresh_cid_table();
        }

        if (call.deferred)
        {
            return;
        }

        if (call.retry)
        {
            // The stub's syscall runs again: once the wait can end or has lasted long enough for a call that says
            // what it waits for, whose thread does not run until then, and else once other threads had their turn.
            k.waiting_calls.insert_or_assign(thread_id, attempt);
            impl::resume_at(cpu, call.trap_address);

            if (call.wait_condition)
            {
                auto& thread = vcpu.thread();
                thread.await_time = call.wait_until;

                thread.await_rerun_condition = [&k, condition = std::move(call.wait_condition)] {
                    const scoped_kernel_access kernel_access{k.win_emu.memory, true};
                    return condition();
                };
            }

            k.win_emu.yield_thread(vcpu);

            return;
        }

        cpu.reg(x86_register::rax, result);
    }

    bool driver_manager::start_pending_initialization(vcpu_context& vcpu)
    {
        auto& k = *this->impl_;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        if (!k.is_setup || k.drivers.empty() || k.win_emu.process.is_wow64_process)
        {
            return false;
        }

        const auto driver = std::ranges::find_if(k.drivers, [](const impl::driver_record& record) {
            return !record.entry_called;
        });

        if (driver == k.drivers.end() || k.in_kernel(vcpu.thread().id))
        {
            return false;
        }

        // Wait for the loader to create the process heap: ntdll's Rtl routines that drivers import use it.
        const auto peb = k.win_emu.process.peb64.value();

        if (!peb || !k.read<uint64_t>(peb + 0x30))
        {
            return false;
        }

        auto& cpu = vcpu.x64_cpu();

        return k.start_driver_entry(vcpu, *driver, cpu.read_instruction_pointer(), true);
    }

    std::optional<int32_t> driver_manager::create_file(
        const syscall_context& c,
        const std::u16string_view path,
        const uint64_t file_handle_address,
        const uint64_t io_status_block_address,
        const uint32_t desired_access,
        const uint32_t create_options,
        const uint32_t share_access,
        const uint32_t file_attributes
    )
    {
        auto& k = *this->impl_;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        if (!k.is_setup || k.devices.empty())
        {
            return std::nullopt;
        }

        const auto resolved = k.resolve_device_path(path);

        if (!resolved)
        {
            return std::nullopt;
        }

        if (!is_user_range(file_handle_address, 8) || !is_user_range(io_status_block_address, 16))
        {
            return kernel::status_access_violation;
        }

        const auto [device, remainder] = *resolved;
        const auto device_name = k.devices.at(device).name;
        const auto top = k.attached_top(device);
        const auto file_object = k.create_file_object(device, remainder);

        k.describe_open(file_object, desired_access, share_access, create_options);

        const auto irp = k.create_irp(k.read<uint8_t>(top + kernel::device_object_layout::stack_size));
        const auto security_context = k.allocate(kernel::io_security_context_layout::size);

        k.write<uint32_t>(security_context + kernel::io_security_context_layout::desired_access, desired_access);

        const auto stack = k.next_stack_location(irp);
        k.write<uint8_t>(stack + kernel::io_stack_location_layout::major_function, kernel::irp_mj_create);
        k.write<uint64_t>(stack + kernel::io_stack_location_layout::create_security_context, security_context);
        k.write<uint32_t>(stack + kernel::io_stack_location_layout::create_options, create_options);

        k.write<uint16_t>(
            stack + kernel::io_stack_location_layout::create_file_attributes, static_cast<uint16_t>(file_attributes)
        );

        k.write<uint16_t>(
            stack + kernel::io_stack_location_layout::create_share_access, static_cast<uint16_t>(share_access)
        );

        k.write<uint64_t>(stack + kernel::io_stack_location_layout::file_object, file_object);
        k.write<uint64_t>(irp + kernel::irp_layout::original_file_object, file_object);
        k.write<uint8_t>(irp + kernel::irp_layout::requestor_mode, 1);
        k.write<uint64_t>(irp + kernel::irp_layout::thread, k.thread_object(c.vcpu.thread().id));

        c.win_emu.callbacks.on_generic_access("Opening driver device", std::u16string(path));
        c.write_status = false;

        k.send_irp(
            c.vcpu,
            top,
            irp,
            c.emu.read_instruction_pointer() + 2,
            [&k, device, file_object, irp, security_context, device_name, file_handle_address, io_status_block_address](
                vcpu_context& current, const int32_t status, const bool asynchronous
            ) {
                if (kernel::nt_success(status) && status != kernel::status_pending)
                {
                    k.mark_handle_created(file_object);

                    io_device_container container{device_name, std::make_unique<driver_device>(device, file_object)};
                    const auto handle = k.win_emu.process.devices.store(std::move(container));

                    k.write<uint64_t>(file_handle_address, handle.bits);
                }
                else
                {
                    k.free_file_object(file_object);
                }

                if (io_status_block_address)
                {
                    k.write<uint64_t>(io_status_block_address, static_cast<uint64_t>(static_cast<int64_t>(status)));

                    k.write<uint64_t>(
                        io_status_block_address + 8, kernel::nt_success(status) ? 1 /* FILE_OPENED */ : 0
                    );
                }

                k.free(security_context);
                k.free_irp(irp);

                if (!asynchronous)
                {
                    k.win_emu.abi().return_value(current.cpu, static_cast<uint64_t>(static_cast<uint32_t>(status)));
                }
            },
            false,
            1
        );

        return kernel::status_pending;
    }

    int32_t driver_manager::device_control(
        const syscall_context& c,
        const uint64_t device,
        const uint64_t file_object,
        const io_device_context& context,
        const uint8_t major_function,
        const uint64_t byte_offset
    )
    {
        auto& k = *this->impl_;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        if (!k.devices.contains(device))
        {
            return kernel::status_invalid_handle;
        }

        if (!is_user_range(context.input_buffer, context.input_buffer_length)
            || !is_user_range(context.output_buffer, context.output_buffer_length)
            || !is_user_range(context.io_status_block.value(), 16))
        {
            return kernel::status_access_violation;
        }

        const auto top = k.attached_top(device);
        const auto irp = k.create_irp(k.read<uint8_t>(top + kernel::device_object_layout::stack_size));
        const auto code = context.io_control_code;
        auto method = kernel::ioctl_method(code);
        const auto input_length = context.input_buffer_length;
        const auto output_length = context.output_buffer_length;

        const auto stack = k.next_stack_location(irp);
        k.write<uint8_t>(stack + kernel::io_stack_location_layout::major_function, major_function);
        k.write<uint32_t>(stack + kernel::io_stack_location_layout::output_buffer_length, output_length);
        k.write<uint32_t>(stack + kernel::io_stack_location_layout::input_buffer_length, input_length);
        k.write<uint32_t>(stack + kernel::io_stack_location_layout::io_control_code, code);
        k.write<uint64_t>(stack + kernel::io_stack_location_layout::file_object, file_object);
        k.write<uint64_t>(irp + kernel::irp_layout::original_file_object, file_object);
        k.write<uint8_t>(irp + kernel::irp_layout::requestor_mode, 1);
        k.write<uint64_t>(irp + kernel::irp_layout::thread, k.thread_object(c.vcpu.thread().id));
        k.write<uint64_t>(irp + kernel::irp_layout::user_iosb, context.io_status_block.value());

        uint64_t system_buffer{};
        uint64_t mdl{};

        const auto copy_input = [&](const size_t size) {
            system_buffer = k.allocate(size);

            if (context.input_buffer && input_length)
            {
                const auto input = c.win_emu.memory.read_memory(context.input_buffer, input_length);
                c.win_emu.memory.write_memory(system_buffer, input.data(), input.size());
            }

            k.write<uint64_t>(irp + kernel::irp_layout::system_buffer, system_buffer);
        };

        const auto map_buffer = [&](const uint64_t buffer, const uint32_t length) {
            mdl = k.allocate(kernel::mdl_layout::header_size + 8 * ((length >> 12) + 2));

            k.write<uint16_t>(mdl + kernel::mdl_layout::mdl_flags, kernel::mdl_mapped_to_system_va);
            k.write<uint64_t>(mdl + kernel::mdl_layout::mapped_system_va, buffer);
            k.write<uint64_t>(mdl + kernel::mdl_layout::start_va, buffer & ~uint64_t{0xFFF});
            k.write<uint32_t>(mdl + kernel::mdl_layout::byte_count, length);
            k.write<uint32_t>(mdl + kernel::mdl_layout::byte_offset, static_cast<uint32_t>(buffer & 0xFFF));
            k.write<uint64_t>(irp + kernel::irp_layout::mdl_address, mdl);
        };

        if (major_function == kernel::irp_mj_read || major_function == kernel::irp_mj_write)
        {
            constexpr uint32_t do_buffered_io = 0x4;
            constexpr uint32_t do_direct_io = 0x10;

            const auto write = major_function == kernel::irp_mj_write;
            const auto buffer = write ? context.input_buffer : context.output_buffer;
            const auto length = write ? input_length : output_length;
            const auto device_flags = k.read<uint32_t>(top + kernel::device_object_layout::flags);

            // Parameters.Read and Parameters.Write: Length, Key, ByteOffset
            k.write<uint32_t>(stack + kernel::io_stack_location_layout::parameters, length);
            k.write<uint32_t>(stack + kernel::io_stack_location_layout::parameters + 0x8, 0);
            k.write<uint64_t>(stack + kernel::io_stack_location_layout::parameters + 0x10, byte_offset);

            if ((device_flags & do_buffered_io) != 0)
            {
                method = kernel::method_buffered;

                if (length)
                {
                    copy_input(length);
                }
            }
            else if ((device_flags & do_direct_io) != 0)
            {
                method = kernel::method_out_direct;

                if (buffer && length)
                {
                    map_buffer(buffer, length);
                }
            }
            else
            {
                method = kernel::method_neither;
                k.write<uint64_t>(irp + kernel::irp_layout::user_buffer, buffer);
            }
        }
        else if (method == kernel::method_buffered)
        {
            if (const auto size = std::max(input_length, output_length))
            {
                copy_input(size);
            }
        }
        else if (method == kernel::method_in_direct || method == kernel::method_out_direct)
        {
            if (input_length)
            {
                copy_input(input_length);
            }

            if (context.output_buffer && output_length)
            {
                map_buffer(context.output_buffer, output_length);
            }
        }
        else
        {
            k.write<uint64_t>(stack + kernel::io_stack_location_layout::type3_input_buffer, context.input_buffer);
            k.write<uint64_t>(irp + kernel::irp_layout::user_buffer, context.output_buffer);
        }

        if (context.io_status_block)
        {
            context.io_status_block.write({});
        }

        c.write_status = false;

        // The I/O manager waits itself for a request of an open whose requests come one after another: the system
        // call returns when the driver has completed the request, with the status it was completed with.
        constexpr uint32_t fo_synchronous_io = 0x2;

        const auto synchronous = (k.read<uint32_t>(file_object + kernel::file_object_layout::flags) & fo_synchronous_io)
            != 0;

        const auto waiting_thread = std::make_shared<uint32_t>(0);

        const auto file_event = file_object + kernel::file_object_layout::event
            + kernel::dispatcher_header_layout::signal_state;

        k.write<int32_t>(file_event, 0);

        k.send_irp(
            c.vcpu,
            top,
            irp,
            c.emu.read_instruction_pointer() + 2,
            [&k,
             context,
             irp,
             system_buffer,
             mdl,
             method,
             output_length,
             synchronous,
             waiting_thread,
             file_object,
             file_event](vcpu_context& current, const int32_t status, const bool asynchronous) {
                if (status == kernel::status_pending && !asynchronous)
                {
                    write_io_status(context, kernel::status_pending);

                    if (synchronous)
                    {
                        auto& thread = current.thread();
                        *waiting_thread = thread.id;

                        thread.await_host_condition = [] {
                            return false;
                        };

                        k.win_emu.yield_thread(current);

                        return;
                    }

                    k.win_emu.abi().return_value(current.cpu, static_cast<uint64_t>(kernel::status_pending));

                    return;
                }

                const auto information = k.read<uint64_t>(irp + kernel::irp_layout::io_status_information);

                if (method == kernel::method_buffered && system_buffer && context.output_buffer && output_length
                    && kernel::nt_success(status))
                {
                    const auto size = static_cast<size_t>(std::min<uint64_t>(information, output_length));
                    const auto output = k.win_emu.memory.read_memory(system_buffer, size);

                    k.win_emu.memory.write_memory(context.output_buffer, output.data(), output.size());
                }

                if (context.io_status_block)
                {
                    context.io_status_block.access([&](IO_STATUS_BLOCK<EmulatorTraits<Emu64>>& block) {
                        block.Information = information;
                    });
                }

                io_device::complete_ioctl(k.win_emu, context, status, asynchronous);

                // The file object may be gone by now: only while its handle is open is there somebody to wait for it.
                const auto* container = k.win_emu.process.devices.get(context.source_handle);
                const auto* opened = container ? container->get_internal_device<driver_device>() : nullptr;

                if ((!context.event || synchronous) && opened && opened->file_object() == file_object)
                {
                    k.write<int32_t>(file_event, 1);
                    k.win_emu.wake_idle_vcpu();
                }

                if (auto* waiting = *waiting_thread ? k.win_emu.process.find_thread_by_id(*waiting_thread) : nullptr)
                {
                    waiting->mark_as_ready(static_cast<NTSTATUS>(status));
                    k.win_emu.wake_idle_vcpu();
                }

                k.free(system_buffer);
                k.free(mdl);
                k.free_irp(irp);

                if (!asynchronous)
                {
                    k.win_emu.abi().return_value(current.cpu, static_cast<uint64_t>(static_cast<uint32_t>(status)));
                }
            },
            false,
            1
        );

        return kernel::status_pending;
    }

    int32_t driver_manager::load_driver_service(const syscall_context& c, const std::u16string_view service_key)
    {
        auto& k = *this->impl_;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        if (k.win_emu.process.is_wow64_process)
        {
            return kernel::status_not_implemented;
        }

        const auto image_path = registry_utils::read_registry_string(
            k.win_emu.registry, std::filesystem::path{service_key}, "ImagePath"
        );

        if (!image_path || image_path->empty())
        {
            k.log().warn("NtLoadDriver: %s has no ImagePath\n", u16_to_u8(service_key).c_str());
            return kernel::status_object_name_not_found;
        }

        // The path of the image in the object namespace, which is how the kernel records it, and as a file.
        auto path = *image_path;
        auto recorded_path = path;
        const auto lower = to_lower(path);

        if (lower.starts_with(u"\\??\\"))
        {
            path = path.substr(4);
        }
        else if (lower.starts_with(u"\\systemroot\\"))
        {
            path = u"C:\\Windows\\" + path.substr(12);
        }
        else if (!lower.starts_with(u"\\") && (path.size() < 2 || path[1] != u':'))
        {
            recorded_path = u"\\SystemRoot\\" + path;
            path = u"C:\\Windows\\" + path;
        }
        else if (!lower.starts_with(u"\\"))
        {
            recorded_path = u"\\??\\" + path;
        }

        const auto separator = service_key.find_last_of(u'\\');

        const std::u16string service_name{
            separator == std::u16string_view::npos ? service_key : service_key.substr(separator + 1),
        };

        for (const auto& driver : k.drivers)
        {
            if (to_lower(driver.service_name) == to_lower(service_name))
            {
                return kernel::status_image_already_loaded;
            }
        }

        std::vector<std::byte> data{};
        const windows_path module_path{path};

        if (!k.win_emu.file_sys.read_file(module_path, &data))
        {
            k.log().warn("NtLoadDriver: cannot read %s\n", u16_to_u8(path).c_str());
            return kernel::status_object_name_not_found;
        }

        k.map_kernel_images();

        if (k.blocked_by_memory_integrity(data))
        {
            k.log().warn("NtLoadDriver: %s is blocked by memory integrity\n", u16_to_u8(path).c_str());
            return kernel::status_driver_blocked;
        }

        if (!k.load_driver_image(data, service_name, module_path, std::move(recorded_path)))
        {
            return kernel::status_invalid_image_format;
        }

        auto& driver = k.drivers.back();

        driver.on_initialized = [&k](vcpu_context& current, const int32_t status) {
            k.win_emu.abi().return_value(current.cpu, static_cast<uint64_t>(static_cast<uint32_t>(status)));
        };

        const auto resume_address = c.emu.read_instruction_pointer() + 2;

        c.write_status = false;

        // A driver that is built on the driver frameworks starts after the framework has.
        if (auto* dependency = k.find_unstarted_dependency(driver))
        {
            const auto name = driver.service_name;

            dependency->on_initialized = [&k, name, resume_address](vcpu_context& current, int32_t) {
                const auto entry = std::ranges::find_if(k.drivers, [&](const impl::driver_record& record) {
                    return record.service_name == name;
                });

                if (entry == k.drivers.end() || !k.start_driver_entry(current, *entry, resume_address, true))
                {
                    k.win_emu.abi().return_value(
                        current.cpu, static_cast<uint64_t>(static_cast<uint32_t>(kernel::status_invalid_image_format))
                    );
                }
            };

            if (k.start_driver_entry(c.vcpu, *dependency, resume_address, false))
            {
                return kernel::status_pending;
            }

            dependency->on_initialized = {};
        }

        if (!k.start_driver_entry(c.vcpu, driver, resume_address, false))
        {
            c.write_status = true;
            return kernel::status_invalid_image_format;
        }

        return kernel::status_pending;
    }

    namespace
    {
        // Cancels requests one after another. Tells whether all of them were done with before it returned; if not,
        // finished runs once the cancel routine of the last one has returned.
        bool cancel_each(
            driver_manager::impl& k,
            vcpu_context& vcpu,
            const std::vector<uint64_t>& requests,
            size_t index,
            const uint64_t resume,
            const std::function<void(vcpu_context&)>& finished
        )
        {
            for (; index < requests.size(); ++index)
            {
                const auto rest = [&k, requests, index, resume, finished](vcpu_context& current, uint64_t) {
                    if (cancel_each(k, current, requests, index + 1, resume, finished))
                    {
                        finished(current);
                    }
                };

                // A cancel routine may complete other requests of the list as well, and they are freed then.
                if (k.pending_irps.contains(requests[index])
                    && k.cancel_irp(vcpu, requests[index], resume, rest, false, 1))
                {
                    return false;
                }
            }

            return true;
        }
    }

    bool driver_manager::is_file_object_signaled(const uint64_t file_object) const
    {
        auto& k = *this->impl_;

        if (!k.is_setup || !file_object)
        {
            return false;
        }

        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        return k.read<int32_t>(
                   file_object + kernel::file_object_layout::event + kernel::dispatcher_header_layout::signal_state
               )
            != 0;
    }

    int32_t driver_manager::cancel_requests(
        const syscall_context& c,
        const cancellation& which,
        const uint64_t io_status_block,
        const int32_t found,
        const int32_t not_found
    )
    {
        constexpr uint32_t fo_synchronous_io = 0x2;

        auto& k = *this->impl_;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        const auto write_block = [&k, io_status_block](const int32_t status) {
            if (io_status_block)
            {
                k.write<uint64_t>(io_status_block, static_cast<uint32_t>(status));
                k.write<uint64_t>(io_status_block + 8, 0);
            }
        };

        std::vector<uint64_t> requests{};

        if (k.is_setup)
        {
            const auto thread = which.thread_id ? k.thread_object(which.thread_id) : 0;

            for (const auto irp : k.pending_irps | std::views::keys)
            {
                const auto file_object = k.read<uint64_t>(irp + kernel::irp_layout::original_file_object);

                const auto synchronous = file_object
                    && (k.read<uint32_t>(file_object + kernel::file_object_layout::flags) & fo_synchronous_io) != 0;

                if ((which.file_object && file_object != which.file_object)
                    || (which.io_status_block
                        && k.read<uint64_t>(irp + kernel::irp_layout::user_iosb) != which.io_status_block)
                    || (thread && k.read<uint64_t>(irp + kernel::irp_layout::thread) != thread)
                    || (which.synchronous && !synchronous) || k.read<uint8_t>(irp + kernel::irp_layout::cancel) != 0)
                {
                    continue;
                }

                requests.push_back(irp);
            }
        }

        if (requests.empty())
        {
            write_block(not_found);
            return not_found;
        }

        // The order the requests were made in, which is the order of their addresses in no way: the list is small.
        std::ranges::sort(requests);

        const auto finished = [&k, write_block, found](vcpu_context& current) {
            write_block(found);
            k.win_emu.abi().return_value(current.cpu, static_cast<uint64_t>(static_cast<uint32_t>(found)));
        };

        if (!cancel_each(k, c.vcpu, requests, 0, c.emu.read_instruction_pointer() + 2, finished))
        {
            c.write_status = false;
            return kernel::status_pending;
        }

        write_block(found);

        return found;
    }

    std::function<bool()> driver_manager::close_file(const uint64_t device, const uint64_t file_object)
    {
        auto& k = *this->impl_;
        const scoped_kernel_access kernel_access{k.win_emu.memory, true};

        if (!k.devices.contains(device))
        {
            return {};
        }

        const auto make_request = [&k, device, file_object](const uint8_t major) {
            auto irp = std::make_shared<uint64_t>(0);

            return impl::call_request{
                .prepare = [&k, device, file_object, major, irp]() -> std::pair<uint64_t, std::vector<uint64_t>> {
                    if (!k.devices.contains(device))
                    {
                        return {0, {}};
                    }

                    const auto top = k.attached_top(device);
                    *irp = k.create_irp(k.read<uint8_t>(top + kernel::device_object_layout::stack_size));

                    const auto stack = k.next_stack_location(*irp);
                    k.write<uint8_t>(stack + kernel::io_stack_location_layout::major_function, major);
                    k.write<uint64_t>(stack + kernel::io_stack_location_layout::file_object, file_object);
                    k.write<uint64_t>(*irp + kernel::irp_layout::original_file_object, file_object);

                    return {k.enter_next_stack_location(top, *irp), {top, *irp}};
                },
                .after =
                    [&k, file_object, major, irp](vcpu_context&, uint64_t) {
                        if (*irp)
                        {
                            k.free_irp(*irp);
                        }

                        if (major == kernel::irp_mj_close)
                        {
                            k.free_file_object(file_object);
                        }
                    },
            };
        };

        std::vector<impl::call_request> calls{};

        // Windows sends these in the thread that closes the handle: the thread that carries them out here is one of
        // the program, as that thread is.
        calls.push_back(make_request(kernel::irp_mj_cleanup));
        calls.push_back(make_request(kernel::irp_mj_close));

        const auto job = k.next_job;

        k.queue_system_job(std::move(calls), 0, true);

        return [&k, job] {
            return !k.system_jobs.contains(job);
        };
    }

    NTSTATUS driver_device::close(windows_emulator& win_emu, const vcpu_context&)
    {
        win_emu.drivers.close_file(this->device_object_, this->file_object_);
        return STATUS_SUCCESS;
    }

} // namespace sogen
