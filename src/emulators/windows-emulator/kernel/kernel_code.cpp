#include "kernel_internal.hpp"

namespace sogen
{
    namespace
    {
        constexpr uint64_t page_size = 0x1000;

        std::string hex(const uint64_t value)
        {
            std::array<char, 24> buffer{};
            (void)snprintf(buffer.data(), buffer.size(), "%" PRIX64, value);

            return buffer.data();
        }

        // What is left of the last page of each writable section that stays mapped: room inside the image where none
        // of its variables are, as RVA and size.
        std::vector<std::pair<uint32_t, uint32_t>> spare_section_room(const std::span<const std::byte> file)
        {
            constexpr uint32_t section_write = 0x80000000;
            constexpr uint32_t section_discardable = 0x02000000;

            const auto read32 = [&](const size_t offset) {
                uint32_t value{};

                if (offset + sizeof(value) <= file.size())
                {
                    std::memcpy(&value, file.data() + offset, sizeof(value));
                }

                return value;
            };

            const size_t nt_headers = read32(0x3C);
            const auto section_count = read32(nt_headers + 4) >> 16;
            const auto sections = nt_headers + 0x18 + (read32(nt_headers + 0x14) & 0xFFFF);
            std::vector<std::pair<uint32_t, uint32_t>> room{};

            for (size_t i = 0; i < section_count; ++i)
            {
                const auto header = sections + i * 40;
                const auto virtual_size = read32(header + 8);
                const auto virtual_address = read32(header + 12);
                const auto characteristics = read32(header + 36);

                if ((characteristics & section_write) == 0 || (characteristics & section_discardable) != 0
                    || virtual_size == 0)
                {
                    continue;
                }

                const auto end = virtual_address + virtual_size;
                const auto page_end = static_cast<uint32_t>((end + page_size - 1) & ~(page_size - 1));

                if (page_end > end)
                {
                    room.emplace_back(end, page_end - end);
                }
            }

            return room;
        }
    }

    namespace kernel
    {
        std::optional<std::vector<std::byte>> root_kernel_file(
            const file_system& file_sys,
            const windows_path& system_root
        )
        {
            const auto path = system_root / std::string("System32") / std::string("ntoskrnl.exe");
            std::vector<std::byte> data{};

            if (file_sys.is_provided(path) || !file_sys.read_file(path, &data))
            {
                return std::nullopt;
            }

            const auto size = size_of_image(data);

            if (!size || size > kernel_space::kernel_image_reserve)
            {
                return std::nullopt;
            }

            return data;
        }
    }

    const mapped_module* driver_manager::impl::map_real_kernel(const uint64_t base)
    {
        const auto system_root = this->win_emu.version.get_system_root();
        const auto file = kernel::root_kernel_file(this->win_emu.file_sys, system_root);

        if (!file)
        {
            return nullptr;
        }

        std::vector<std::byte> image{};

        try
        {
            image = kernel::rebase_image(*file, base);
        }
        catch (const std::exception& e)
        {
            this->log().warn(
                "The emulation root's ntoskrnl.exe cannot be mapped (%s); the kernel is the emulator's own\n", e.what()
            );

            return nullptr;
        }

        const auto* mod = this->win_emu.mod_manager.map_module_from_bytes(
            image,
            system_root / std::string("System32") / std::string("ntoskrnl.exe"),
            0,
            this->log(),
            &this->kernel_memory()
        );

        if (!mod || mod->image_base != base)
        {
            throw std::runtime_error("Failed to map the emulation root's ntoskrnl.exe");
        }

        real_kernel_image real{};

        for (const auto& section : mod->sections)
        {
            if (is_executable(section.region.permissions))
            {
                real.code.emplace_back(section.region.start, section.region.length);
            }
            else if (is_writable(section.region.permissions))
            {
                real.data.emplace_back(section.region.start, section.region.length);
            }
        }

        for (const auto& [rva, size] : spare_section_room(*file))
        {
            real.spare_data.emplace_back(base + rva, size);
        }

        const auto nt_headers = this->read<uint32_t>(base + 0x3C);
        const auto exception_directory = base + nt_headers + 0x18 + 112 + 3 * 8;

        real.function_table_rva = this->read<uint32_t>(exception_directory);
        real.function_count = this->read<uint32_t>(exception_directory + 4) / 12;

        // Whatever runs into the kernel's code goes on where the emulator says (kernel_code_target).
        this->win_emu.emu().hook_memory_range_execution(
            base, mod->size_of_image, [this](cpu_interface& cpu, const uint64_t address) {
                this->win_emu.dispatch_on_cpu(cpu, [&] {
                    const scoped_kernel_access kernel_access{this->win_emu.memory, true};

                    if (const auto target = this->kernel_code_target(address))
                    {
                        this->win_emu.vcpu(cpu.index()).x64_cpu().reg(x86_register::rip, *target);
                    }
                });
            }
        );

        if (!this->win_emu.emulation_root.empty())
        {
            std::string error{};
            real.symbols = kernel::image_symbols::load(this->win_emu.emulation_root / "symbols", *file, error);

            if (real.symbols)
            {
                this->log().info("Kernel symbols: %zu public symbols of ntoskrnl.exe\n", real.symbols->size());
            }
            else
            {
                this->log().info("The kernel has no symbols (%s); only its exports are known\n", error.c_str());
            }
        }

        this->real_kernel = std::move(real);
        this->log().info("The kernel is the emulation root's ntoskrnl.exe; its code is there and does not run\n");

        return mod;
    }

    uint64_t driver_manager::impl::make_routine_stub(const uint32_t trap_id)
    {
        if (!this->routine_stub_region)
        {
            this->routine_stub_region = this->reserve_image_range(kernel::routine_stub_region_size);

            if (!this->kernel_memory().allocate_memory(
                    this->routine_stub_region, kernel::routine_stub_region_size, memory_permission::read_exec
                ))
            {
                throw std::runtime_error("Failed to allocate the stubs of the kernel's routines");
            }
        }

        if ((this->routine_stub_count + 1) * kernel::stub_size > kernel::routine_stub_region_size)
        {
            throw std::runtime_error("Too many routines of the kernel");
        }

        const auto address = this->routine_stub_region + this->routine_stub_count * kernel::stub_size;
        const auto stub = kernel::make_stub(trap_id);

        this->win_emu.memory.write_memory(address, stub.data(), stub.size());
        ++this->routine_stub_count;

        return address;
    }

    void driver_manager::impl::route_real_kernel()
    {
        const auto& real = *this->real_kernel;
        const auto base = this->ntoskrnl->image_base;

        const auto is_code = [&](const uint64_t address) {
            return std::ranges::any_of(real.code, [&](const auto& range) {
                return address - range.first < range.second;
            });
        };

        const auto symbol = [&](const std::string_view name) -> std::optional<uint64_t> {
            const auto rva = real.symbols ? real.symbols->find(name) : std::nullopt;
            return rva ? std::optional<uint64_t>{base + *rva} : std::nullopt;
        };

        // The routines that only raise the exception a debugger answers run as they are, so that it comes from inside
        // the kernel. Their bounds are the image's unwind data.
        auto& running = this->real_kernel->running;

        for (const std::string_view name :
             {"DbgPrompt", "DebugPrompt", "DbgBreakPoint", "DbgBreakPointWithStatus", "DbgUserBreakPoint"})
        {
            const auto address = this->exports_by_name.contains(std::string(name))
                ? std::optional{this->exports_by_name.at(std::string(name))}
                : symbol(name);

            if (!address || !is_code(*address) || !real.function_count)
            {
                continue;
            }

            const auto table = base + real.function_table_rva;
            uint32_t low = 0;
            uint32_t high = real.function_count;

            while (low < high)
            {
                const auto middle = low + (high - low) / 2;
                const auto begin = base + this->read<uint32_t>(table + uint64_t{middle} * 12);
                const auto end = base + this->read<uint32_t>(table + uint64_t{middle} * 12 + 4);

                if (*address < begin)
                {
                    high = middle;
                }
                else if (*address >= end)
                {
                    low = middle + 1;
                }
                else
                {
                    running.emplace_back(begin, end);
                    break;
                }
            }
        }

        const auto runs = [&](const uint64_t address) {
            return std::ranges::any_of(running, [&](const auto& range) {
                return address >= range.first && address < range.second;
            });
        };

        std::unordered_map<std::string_view, uint32_t> traps{};
        std::vector<std::pair<std::string_view, uint32_t>> internal{};
        const auto& apis = kernel::api_definitions();

        for (size_t i = 0; i < apis.size(); ++i)
        {
            const auto trap = static_cast<uint32_t>(kernel::trap_api_first + i);

            if (apis[i].module != "ntoskrnl.exe" && apis[i].module != "hal.dll")
            {
                continue;
            }

            if (apis[i].internal)
            {
                internal.emplace_back(apis[i].name, trap);
            }
            else
            {
                traps.try_emplace(apis[i].name, trap);
            }
        }

        // A function the emulator implements traps into it, one that ntdll has goes on in ntdll's routine, and the rest
        // names itself in the log when it is called. Several names of one address go where the first of these takes it.
        for (const auto& symbol_entry : this->ntoskrnl->exports)
        {
            if (const auto trap = traps.find(symbol_entry.name); trap != traps.end() && is_code(symbol_entry.address)
                && !runs(symbol_entry.address) && !this->code_redirects.contains(symbol_entry.address))
            {
                this->code_redirects.emplace(symbol_entry.address, this->make_routine_stub(trap->second));
            }
        }

        for (const auto& symbol_entry : this->ntoskrnl->exports)
        {
            if (!is_code(symbol_entry.address) || runs(symbol_entry.address)
                || this->code_redirects.contains(symbol_entry.address))
            {
                continue;
            }

            const auto alias = kernel::ntdll_alias(symbol_entry.name);

            if (const auto target = this->find_ntdll_export(alias ? *alias : std::string_view{symbol_entry.name}))
            {
                this->code_redirects.emplace(symbol_entry.address, target);
            }
            else
            {
                this->unimplemented_stubs.insert(symbol_entry.address);
            }
        }

        // The routines the kernel does not export are where its symbols put them. Without symbols they are only the
        // emulator's stubs, which drivers get handed as the routines' addresses.
        for (const auto& [name, trap] : internal)
        {
            const auto stub = this->make_routine_stub(trap);
            const auto address = symbol(name);

            if (address && is_code(*address))
            {
                this->code_redirects.insert_or_assign(*address, stub);
                this->internal_routines.emplace(std::string(name), *address);
            }
            else
            {
                this->internal_routines.emplace(std::string(name), stub);
            }
        }

        this->kernel_return_stub = this->make_routine_stub(kernel::trap_kernel_return);
        this->system_thread_stub = this->make_routine_stub(kernel::trap_system_thread);

        // A routine the emulator calls returns where DriverEntry returns to on Windows: into PnpCallDriverEntry, after
        // its call through the dispatcher of control flow guard.
        const auto caller = symbol("PnpCallDriverEntry");
        const auto dispatcher = symbol("_guard_dispatch_icall");

        if (caller && dispatcher && is_code(*caller))
        {
            std::array<uint8_t, 0x100> code{};
            this->win_emu.memory.read_memory(*caller, code.data(), code.size());

            for (size_t i = 0; i + 5 <= code.size(); ++i)
            {
                int32_t displacement{};
                std::memcpy(&displacement, code.data() + i + 1, sizeof(displacement));

                const auto next = *caller + i + 5;

                if (code.at(i) == 0xE8 && next + static_cast<int64_t>(displacement) == *dispatcher)
                {
                    this->code_redirects.insert_or_assign(next, this->kernel_return_stub);
                    this->kernel_return_stub = next;
                    break;
                }
            }
        }

        // A thread of the kernel begins where the kernel's own begin.
        if (const auto start = symbol("KiStartSystemThread"); start && is_code(*start))
        {
            this->code_redirects.insert_or_assign(*start, this->system_thread_stub);
            this->system_thread_stub = *start;
        }

        const auto worker = symbol("ExpWorkerThread");
        this->worker_thread_start = worker && is_code(*worker) ? *worker : this->system_thread_stub;

        // The idle process and the first idle thread are variables of the kernel, and its code tells a thread of
        // the idle process by the address of the first.
        const auto variable = [&](const std::string_view name, const uint64_t size) {
            const auto address = symbol(name).value_or(0);
            return address && !is_code(address) && address - base + size <= this->ntoskrnl->size_of_image ? address : 0;
        };

        const auto routine = [&](const std::string_view name) {
            const auto address = symbol(name).value_or(0);
            return address && is_code(address) ? address : 0;
        };

        this->idle.process = variable("KiInitialProcess", kernel::eprocess_layout::size);
        this->idle.thread = variable("KiInitialThread", kernel::ethread_layout::size);
        this->idle.process_variable = variable("PsIdleProcess", sizeof(uint64_t));
        this->idle.idle_loop = routine("KiIdleLoop");
        this->idle.dpc_delegate = routine("KiExecuteDpcDelegate");
        this->idle.smt_isolation = routine("KiExecuteSmtIsolationThread");

        // The entries of the queued spin locks name variables inside the kernel, in room that none of its own has.
        constexpr uint64_t table_size = uint64_t{kernel::queued_lock_count} * kernel::queued_lock_stride;

        this->queued_lock_table = 0;

        for (const auto& [start, size] : real.spare_data)
        {
            const auto aligned = (start + kernel::queued_lock_stride - 1) & ~(kernel::queued_lock_stride - 1);

            if (aligned + table_size <= start + size)
            {
                this->queued_lock_table = aligned;
                break;
            }
        }

        if (!this->queued_lock_table)
        {
            this->queued_lock_table = this->allocate(static_cast<size_t>(table_size));
        }
    }

    std::optional<uint64_t> driver_manager::impl::kernel_code_target(const uint64_t address)
    {
        if (!this->real_kernel)
        {
            return std::nullopt;
        }

        if (const auto entry = this->code_redirects.find(address); entry != this->code_redirects.end())
        {
            return entry->second;
        }

        const auto within = [&](const auto& ranges, const bool by_size) {
            return std::ranges::any_of(ranges, [&](const auto& range) {
                return by_size ? address - range.first < range.second
                               : address >= range.first && address < range.second;
            });
        };

        if (!within(this->real_kernel->code, true) || within(this->real_kernel->running, false))
        {
            return std::nullopt;
        }

        // Code the emulator has nothing for: a stub that names it in the log once and answers STATUS_NOT_IMPLEMENTED.
        const auto thunk = this->make_thunk(this->describe_kernel_address(address));
        this->code_redirects.emplace(address, thunk);

        return thunk;
    }

    std::string driver_manager::impl::describe_kernel_address(const uint64_t address) const
    {
        const auto rva = address - this->ntoskrnl->image_base;
        std::string name{};
        uint64_t offset = rva;

        if (const auto nearest = this->real_kernel && this->real_kernel->symbols
                ? this->real_kernel->symbols->nearest(static_cast<uint32_t>(rva))
                : std::nullopt)
        {
            name = nearest->first;
            offset = nearest->second;
        }
        else
        {
            uint64_t best = 0;

            for (const auto& symbol_entry : this->ntoskrnl->exports)
            {
                if (symbol_entry.address <= address && symbol_entry.address > best)
                {
                    best = symbol_entry.address;
                    name = symbol_entry.name;
                }
            }

            if (best)
            {
                offset = address - best;
            }
        }

        std::string text = "ntoskrnl.exe";

        if (!name.empty())
        {
            text += "!" + name;
        }

        if (offset || name.empty())
        {
            text += "+0x" + hex(offset);
        }

        return text;
    }

    std::optional<uint64_t> driver_manager::impl::kernel_symbol(const std::string_view name) const
    {
        if (!this->real_kernel || !this->real_kernel->symbols)
        {
            return std::nullopt;
        }

        const auto rva = this->real_kernel->symbols->find(name);

        return rva ? std::optional<uint64_t>{this->ntoskrnl->image_base + *rva} : std::nullopt;
    }

    uint64_t driver_manager::impl::internal_routine(const std::string_view name) const
    {
        const auto entry = this->internal_routines.find(std::string(name));

        if (entry == this->internal_routines.end())
        {
            throw std::runtime_error("The kernel has no routine " + std::string(name));
        }

        return entry->second;
    }
}
