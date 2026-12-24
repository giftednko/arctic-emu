#include "kernel_internal.hpp"

#include "../physical_memory.hpp"

// Paging as the kernel and the processor see it. There are no page tables under the emulation, so they are made from
// the memory there is whenever they are read: each address space has its page directory, the frame its EPROCESS
// names, the kernel half is mapped by tables all of them share, and each page that is asked about gets a frame of
// physical memory of its own. The directory maps itself at an index picked at random while the system starts, and the
// tables are read there (PteBase) as on Windows.
namespace sogen
{
    namespace
    {
        constexpr uint64_t page_size = 0x1000;

        constexpr uint64_t entry_present = 0x1;
        constexpr uint64_t entry_writable = 0x2;
        constexpr uint64_t entry_user = 0x4;
        constexpr uint64_t entry_accessed = 0x20;
        constexpr uint64_t entry_dirty = 0x40;

        // MMPTE_HARDWARE.CopyOnWrite and .Write: bits the processor leaves to Windows.
        constexpr uint64_t entry_copy_on_write = 0x200;
        constexpr uint64_t entry_software_write = 0x800;
        constexpr uint64_t entry_no_execute = 1ULL << 63;
        constexpr uint64_t frame_mask = 0x000FFFFFFFFFF000ULL;

        // An entry that names a table: present, writable, accessed and dirty, as Windows makes them.
        constexpr uint64_t table_flags = entry_present | entry_writable | entry_accessed | entry_dirty;

        constexpr uint32_t self_map_slot_count = 0x100;
        constexpr uint32_t first_kernel_slot = 0x100;
        constexpr uint64_t slot_size = 1ULL << 39;

        uint64_t canonical(const uint64_t address)
        {
            return (address & (1ULL << 47)) != 0 ? address | 0xFFFF000000000000ULL : address & 0x0000FFFFFFFFFFFFULL;
        }

        // What one entry of a table of this level maps: 4 KB at level 1, up to 512 GB at level 4.
        uint64_t entry_span(const uint8_t level)
        {
            return 1ULL << (12 + 9 * (level - 1));
        }

        uint32_t index_at(const uint64_t address, const uint8_t level)
        {
            return static_cast<uint32_t>((address >> (12 + 9 * (level - 1))) & 0x1FF);
        }

        uint64_t mix(uint64_t& state)
        {
            // splitmix64
            state += 0x9E3779B97F4A7C15ULL;

            auto value = state;
            value = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9ULL;
            value = (value ^ (value >> 27)) * 0x94D049BB133111EBULL;

            return value ^ (value >> 31);
        }

        // Whether any memory is committed in a range, which may end at the top of the address space.
        bool has_memory(memory_manager& memory, uint64_t start, uint64_t size)
        {
            while (size)
            {
                const auto info = memory.get_region_info(start);

                if (info.is_committed)
                {
                    return true;
                }

                const auto next = info.start + info.length;

                if (next <= start || next - start >= size)
                {
                    return false;
                }

                size -= next - start;
                start = next;
            }

            return false;
        }
    }

    uint64_t driver_manager::impl::current_directory() const
    {
        return kernel_space::directory_table_base(this->win_emu.process.process_id);
    }

    uint64_t driver_manager::impl::pte_address(const uint64_t address) const
    {
        return this->pte_base + ((address >> 9) & 0x7FFFFFFFF8ULL);
    }

    void driver_manager::impl::register_directory(const uint64_t directory)
    {
        const page_key key{.directory = directory, .address = 0, .level = 4};
        const auto frame = directory >> 12;

        if (const auto owner = this->pages_by_frame.find(frame);
            owner != this->pages_by_frame.end() && owner->second != key)
        {
            this->log().warn("The page directory 0x%" PRIx64 " is in a frame that already holds a page\n", directory);
            return;
        }

        this->frames_by_page.insert_or_assign(key, frame);
        this->pages_by_frame.insert_or_assign(frame, key);
    }

    uint64_t driver_manager::impl::frame_of(const page_key& key)
    {
        if (const auto entry = this->frames_by_page.find(key); entry != this->frames_by_page.end())
        {
            return entry->second;
        }

        // The memory manager takes free pages from wherever they are.
        uint64_t state = this->win_emu.machine_seed() ^ (key.directory * 0x9E3779B97F4A7C15ULL) ^ key.address
            ^ (uint64_t{key.level} << 56);

        for (;;)
        {
            const auto frame = physical_memory::page_at(mix(state) % physical_memory::page_count);

            if (frame && !this->pages_by_frame.contains(frame))
            {
                this->frames_by_page.emplace(key, frame);
                this->pages_by_frame.emplace(frame, key);

                return frame;
            }
        }
    }

    driver_manager::impl::page_key driver_manager::impl::data_page(
        const uint64_t directory,
        const uint64_t address
    ) const
    {
        const auto page = address & ~(page_size - 1);

        if (page < kernel::system_range_start)
        {
            return {.directory = directory, .address = page, .level = 0};
        }

        // The kernel's view of the shared page is the program's page.
        if (page == kernel_space::shared_user_data)
        {
            return {.directory = this->current_directory(), .address = kernel::kuser_shared_data, .level = 0};
        }

        return {.directory = 0, .address = page, .level = 0};
    }

    uint64_t driver_manager::impl::page_entry(const uint64_t directory, const uint64_t page)
    {
        const auto kernel_half = page >= kernel::system_range_start;

        if (const auto io = this->io_space_frames.find(page); kernel_half && io != this->io_space_frames.end())
        {
            return (io->second << 12) | entry_present | entry_writable | entry_accessed | entry_dirty
                | entry_software_write | entry_no_execute;
        }

        // Only the program's address space has a user half here.
        if (!kernel_half && directory != this->current_directory())
        {
            return 0;
        }

        auto& memory = kernel_half ? this->kernel_memory() : this->win_emu.memory;
        const auto info = memory.get_region_info(page);
        const auto access = info.permissions.common & memory_permission::all;

        if (!info.is_committed || info.permissions.is_guarded() || access == memory_permission::none)
        {
            return 0;
        }

        auto entry = (this->frame_of(this->data_page(directory, page)) << 12) | entry_present | entry_accessed;

        if (!kernel_half)
        {
            entry |= entry_user;
        }

        if (info.permissions.is_copy_on_write())
        {
            entry |= entry_copy_on_write;
        }
        else if (is_writable(access))
        {
            entry |= entry_writable | entry_dirty | entry_software_write;
        }

        if (!is_executable(access))
        {
            entry |= entry_no_execute;
        }

        return entry;
    }

    uint64_t driver_manager::impl::table_entry(const uint64_t frame, const uint32_t index)
    {
        const auto owner = this->pages_by_frame.find(frame);

        if (owner == this->pages_by_frame.end() || owner->second.level == 0)
        {
            // A frame that is no table: what it holds, read as the processor would read it.
            uint64_t value{};
            this->read_physical((frame << 12) + uint64_t{index} * sizeof(uint64_t), &value, sizeof(value));

            return value;
        }

        const auto table = owner->second;

        if (table.level == 4 && index == this->self_map_index)
        {
            return (frame << 12) | table_flags | entry_no_execute;
        }

        const auto start = table.level == 4 ? canonical(uint64_t{index} << 39)
                                            : table.address + uint64_t{index} * entry_span(table.level);

        const auto kernel_half = start >= kernel::system_range_start;
        const auto directory = kernel_half ? uint64_t{0} : table.directory;

        if (table.level == 1)
        {
            return this->page_entry(table.directory ? table.directory : this->current_directory(), start);
        }

        if (!kernel_half && directory != this->current_directory())
        {
            return 0;
        }

        auto& memory = kernel_half ? this->kernel_memory() : this->win_emu.memory;

        if (!has_memory(memory, start, entry_span(table.level)))
        {
            return 0;
        }

        const auto next = this->frame_of(
            {.directory = directory, .address = start, .level = static_cast<uint8_t>(table.level - 1)}
        );

        return (next << 12) | table_flags | (kernel_half ? 0 : entry_user);
    }

    std::optional<uint64_t> driver_manager::impl::mapping_entry(const uint64_t directory, const uint64_t address)
    {
        if (canonical(address) != address)
        {
            return std::nullopt;
        }

        auto frame = directory >> 12;
        uint64_t entry{};

        for (uint8_t level = 4; level >= 1; --level)
        {
            entry = this->table_entry(frame, index_at(address, level));

            if ((entry & entry_present) == 0)
            {
                return std::nullopt;
            }

            frame = (entry & frame_mask) >> 12;
        }

        return entry;
    }

    std::optional<uint64_t> driver_manager::impl::translate(const uint64_t directory, const uint64_t address)
    {
        const auto entry = this->mapping_entry(directory, address);

        if (!entry)
        {
            return std::nullopt;
        }

        return (*entry & frame_mask) | (address & (page_size - 1));
    }

    std::optional<uint64_t> driver_manager::impl::frame_for_access(const uint64_t address, const bool write)
    {
        const auto entry = this->mapping_entry(this->current_directory(), address);

        if (!entry || (write && (*entry & (entry_writable | entry_copy_on_write)) == 0))
        {
            return std::nullopt;
        }

        return (*entry & frame_mask) >> 12;
    }

    void driver_manager::impl::read_physical(uint64_t address, void* data, size_t size)
    {
        const scoped_kernel_access kernel_access{this->win_emu.memory, true};
        auto* out = static_cast<std::byte*>(data);

        while (size)
        {
            const auto frame = address >> 12;
            const auto offset = address & (page_size - 1);
            const auto chunk = static_cast<size_t>(std::min<uint64_t>(size, page_size - offset));
            const auto owner = this->pages_by_frame.find(frame);

            if (!physical_memory::is_ram(frame))
            {
                // Nothing answers there.
                std::memset(out, 0xFF, chunk);
            }
            else if (owner == this->pages_by_frame.end())
            {
                const auto loose = this->loose_frames.find(frame);

                if (loose == this->loose_frames.end())
                {
                    std::memset(out, 0, chunk);
                }
                else
                {
                    std::memcpy(out, loose->second.data() + offset, chunk);
                }
            }
            else if (owner->second.level != 0)
            {
                std::array<uint64_t, page_size / sizeof(uint64_t)> entries{};
                const auto first = static_cast<uint32_t>(offset / sizeof(uint64_t));
                const auto last = static_cast<uint32_t>((offset + chunk - 1) / sizeof(uint64_t));

                for (auto index = first; index <= last; ++index)
                {
                    entries[index] = this->table_entry(frame, index);
                }

                std::memcpy(out, reinterpret_cast<const std::byte*>(entries.data()) + offset, chunk);
            }
            else
            {
                const auto page = owner->second;

                if (page.address < kernel::system_range_start && page.directory != this->current_directory())
                {
                    std::memset(out, 0, chunk);
                }
                else
                {
                    this->win_emu.memory.read_memory(page.address + offset, out, chunk);
                }
            }

            out += chunk;
            address += chunk;
            size -= chunk;
        }
    }

    void driver_manager::impl::write_physical(uint64_t address, const void* data, size_t size)
    {
        const scoped_kernel_access kernel_access{this->win_emu.memory, true};
        const auto* in = static_cast<const std::byte*>(data);

        while (size)
        {
            const auto frame = address >> 12;
            const auto offset = address & (page_size - 1);
            const auto chunk = static_cast<size_t>(std::min<uint64_t>(size, page_size - offset));
            const auto owner = this->pages_by_frame.find(frame);

            if (physical_memory::is_ram(frame))
            {
                if (owner == this->pages_by_frame.end())
                {
                    auto& loose = this->loose_frames[frame];
                    loose.resize(page_size);
                    std::memcpy(loose.data() + offset, in, chunk);
                }
                else if (
                    owner->second.level == 0
                    && (owner->second.address >= kernel::system_range_start
                        || owner->second.directory == this->current_directory())
                )
                {
                    this->win_emu.memory.write_memory(owner->second.address + offset, in, chunk);
                }
                else if (owner->second.level != 0 && !this->page_table_write_reported)
                {
                    // The tables are made from the memory there is, so what is written to them changes nothing.
                    this->page_table_write_reported = true;

                    this->log().warn(
                        "A driver wrote to a page table at 0x%" PRIx64 "; the mapping stays as it is\n", address
                    );
                }
            }

            in += chunk;
            address += chunk;
            size -= chunk;
        }
    }

    uint64_t driver_manager::impl::virtual_for_physical(const uint64_t address)
    {
        const auto owner = this->pages_by_frame.find(address >> 12);

        if (owner == this->pages_by_frame.end())
        {
            return 0;
        }

        const auto offset = address & (page_size - 1);

        if (owner->second.level == 0)
        {
            // The shared page was the kernel's before it was the program's.
            const auto page = owner->second.address == kernel::kuser_shared_data ? kernel_space::shared_user_data
                                                                                 : owner->second.address;

            return page + offset;
        }

        // A table is where the directory's map of itself shows it.
        auto mapped = owner->second.address;

        for (uint8_t level = 0; level < owner->second.level; ++level)
        {
            mapped = this->pte_address(mapped);
        }

        return (mapped & ~(page_size - 1)) + offset;
    }

    bool driver_manager::impl::assign_contiguous_frames(
        const uint64_t address,
        const uint64_t pages,
        const uint64_t lowest_address,
        const uint64_t highest_address,
        const uint64_t boundary
    )
    {
        const auto lowest_page = (lowest_address + page_size - 1) >> 12;
        const auto highest_page = std::min<uint64_t>(highest_address >> 12, physical_memory::highest_page);
        const auto boundary_pages = boundary >> 12;

        if (!pages)
        {
            return false;
        }

        uint64_t state = this->win_emu.machine_seed() ^ address;
        const auto origin = mix(state) % physical_memory::page_count;

        for (uint64_t step = 0; step < physical_memory::page_count; ++step)
        {
            const auto first = physical_memory::page_at((origin + step) % physical_memory::page_count);

            if (!first || first < lowest_page || first + pages - 1 > highest_page
                || (boundary_pages && first / boundary_pages != (first + pages - 1) / boundary_pages))
            {
                continue;
            }

            bool free = true;

            for (uint64_t i = 0; i < pages && free; ++i)
            {
                free = physical_memory::is_ram(first + i) && !this->pages_by_frame.contains(first + i);
            }

            if (!free)
            {
                continue;
            }

            for (uint64_t i = 0; i < pages; ++i)
            {
                const auto key = this->data_page(0, address + i * page_size);

                if (const auto previous = this->frames_by_page.find(key); previous != this->frames_by_page.end())
                {
                    this->pages_by_frame.erase(previous->second);
                }

                this->frames_by_page.insert_or_assign(key, first + i);
                this->pages_by_frame.insert_or_assign(first + i, key);
            }

            return true;
        }

        return false;
    }

    void driver_manager::impl::release_frames(const uint64_t address, const uint64_t size)
    {
        for (uint64_t offset = 0; offset < size; offset += page_size)
        {
            const auto key = this->data_page(0, address + offset);

            if (const auto entry = this->frames_by_page.find(key); entry != this->frames_by_page.end())
            {
                this->pages_by_frame.erase(entry->second);
                this->frames_by_page.erase(entry);
            }
        }
    }

    uint64_t driver_manager::impl::map_io_space(const uint64_t physical, const uint64_t size)
    {
        if (!size)
        {
            return 0;
        }

        const auto first = physical & ~(page_size - 1);
        const auto length = ((physical & (page_size - 1)) + size + page_size - 1) & ~(page_size - 1);
        const auto base = this->reserve_image_range(static_cast<size_t>(length));

        const auto mapped = this->kernel_memory().allocate_mmio(
            base,
            static_cast<size_t>(length),
            [this, first](const uint64_t offset, void* data, const size_t count) {
                this->read_physical(first + offset, data, count);
            },
            [this, first](const uint64_t offset, const void* data, const size_t count) {
                this->write_physical(first + offset, data, count);
            }
        );

        if (!mapped)
        {
            return 0;
        }

        this->io_space_mappings.emplace(base, length);

        for (uint64_t offset = 0; offset < length; offset += page_size)
        {
            this->io_space_frames.emplace(base + offset, (first + offset) >> 12);
        }

        return base + (physical & (page_size - 1));
    }

    void driver_manager::impl::unmap_io_space(const uint64_t address)
    {
        auto mapping = this->io_space_mappings.upper_bound(address);

        if (mapping == this->io_space_mappings.begin())
        {
            return;
        }

        --mapping;

        if (address - mapping->first >= mapping->second)
        {
            return;
        }

        for (uint64_t offset = 0; offset < mapping->second; offset += page_size)
        {
            this->io_space_frames.erase(mapping->first + offset);
        }

        this->kernel_memory().release_memory(mapping->first, static_cast<size_t>(mapping->second));
        this->io_space_mappings.erase(mapping);
    }

    void driver_manager::impl::setup_paging()
    {
        // The directory maps itself at a slot of the kernel half that nothing else is in, picked at random.
        uint64_t state = this->win_emu.machine_seed() ^ 0x5054454261736521ULL;

        for (uint32_t attempt = 0; attempt < 0x1000 && !this->pte_base; ++attempt)
        {
            const auto slot = first_kernel_slot + static_cast<uint32_t>(mix(state) % self_map_slot_count);
            const auto start = canonical(uint64_t{slot} << 39);

            if (!has_memory(this->kernel_memory(), start, slot_size))
            {
                this->self_map_index = slot;
                this->pte_base = start;
            }
        }

        if (!this->pte_base)
        {
            throw std::runtime_error("No room for the page tables in the kernel half");
        }

        const auto window = this->kernel_memory().allocate_mmio(
            this->pte_base,
            static_cast<size_t>(slot_size),
            [this](const uint64_t offset, void* data, const size_t size) {
                const auto physical = this->translate(this->current_directory(), this->pte_base + offset);

                if (physical)
                {
                    this->read_physical(*physical, data, size);
                }
                else
                {
                    std::memset(data, 0, size);
                }
            },
            [this](const uint64_t offset, const void* data, const size_t size) {
                if (const auto physical = this->translate(this->current_directory(), this->pte_base + offset))
                {
                    this->write_physical(*physical, data, size);
                }
            }
        );

        if (!window)
        {
            throw std::runtime_error("Failed to map the page tables");
        }

        if (const auto variable = this->kernel_symbol("MmPteBase"))
        {
            this->write<uint64_t>(*variable, this->pte_base);
        }

        // The PFN database is at a slot of its own as well, and mapped where it describes memory.
        for (uint32_t attempt = 0; attempt < 0x1000 && !this->pfn_database; ++attempt)
        {
            const auto slot = first_kernel_slot + static_cast<uint32_t>(mix(state) % self_map_slot_count);
            const auto start = canonical(uint64_t{slot} << 39);

            if (!has_memory(this->kernel_memory(), start, slot_size))
            {
                this->pfn_database = start;
            }
        }

        if (!this->pfn_database)
        {
            throw std::runtime_error("No room for the PFN database in the kernel half");
        }

        constexpr auto entry_size = kernel::pfn_layout::size;

        for (const auto& run : physical_memory::runs)
        {
            const auto first = (this->pfn_database + run.base_page * entry_size) & ~(page_size - 1);

            const auto end = (this->pfn_database + (run.base_page + run.page_count) * entry_size + page_size - 1)
                & ~(page_size - 1);

            const auto mapped = this->kernel_memory().allocate_mmio(
                first,
                static_cast<size_t>(end - first),
                [this, first](const uint64_t offset, void* data, const size_t size) {
                    this->read_pfn_database(first + offset - this->pfn_database, data, size);
                },
                [this, first](const uint64_t offset, const void*, size_t) {
                    if (!this->pfn_write_reported)
                    {
                        this->pfn_write_reported = true;

                        this->log().warn(
                            "A driver wrote to the PFN database at 0x%" PRIx64 "; the entries stay as they are\n",
                            first + offset
                        );
                    }
                }
            );

            if (!mapped)
            {
                throw std::runtime_error("Failed to map the PFN database");
            }
        }

        this->relocate_paging_values();

        // A hypervisor names its structures, and the page tables it keeps for its guest, by physical addresses. The
        // backend's processor runs without paging and has no physical memory: it asks here.
        this->win_emu.x64_emu().set_physical_memory({
            .read = [this](
                        const uint64_t address, void* data, const size_t size
                    ) { this->read_physical(address, data, size); },
            .write = [this](
                         const uint64_t address, const void* data, const size_t size
                     ) { this->write_physical(address, data, size); },
            .physical_of =
                [this](const uint64_t linear) {
                    const scoped_kernel_access kernel_access{this->win_emu.memory, true};
                    return this->translate(this->current_directory(), linear);
                },
            .linear_of = [this](const uint64_t physical) -> std::optional<uint64_t> {
                const auto linear = this->virtual_for_physical(physical);
                return linear ? std::optional{linear} : std::nullopt;
            },
        });

        // What the processor counts by its time stamp counter for a hypervisor - the VMX-preemption timer of a guest -
        // counts by the clock RDTSC is answered from.
        if (!this->win_emu.native_timestamp_counter_frequency())
        {
            this->win_emu.x64_emu().set_time_stamp_source([this] { return this->win_emu.clock().timestamp_counter(); });
        }
    }

    std::array<std::byte, kernel::pfn_layout::size> driver_manager::impl::pfn_entry(const uint64_t frame)
    {
        using layout = kernel::pfn_layout;

        std::array<std::byte, layout::size> entry{};

        const auto put = [&entry](const uint64_t offset, const auto value) {
            std::memcpy(entry.data() + offset, &value, sizeof(value));
        };

        if (!physical_memory::is_ram(frame))
        {
            return entry;
        }

        // A frame that holds nothing is on the list of zeroed pages.
        put(layout::pte_frame, layout::pfn_exists);

        const auto owner = this->pages_by_frame.find(frame);

        if (owner == this->pages_by_frame.end())
        {
            return entry;
        }

        const auto page = owner->second;
        uint64_t pte_address{};
        uint64_t table_frame{};

        // MM_READWRITE, what tables have.
        uint64_t protection = 4;

        if (page.level == 0)
        {
            // The shared page was the kernel's before it was the program's.
            const auto address = page.address == kernel::kuser_shared_data && page.directory
                ? kernel_space::shared_user_data
                : page.address;

            const auto kernel_half = address >= kernel::system_range_start;
            const auto info = (kernel_half ? this->kernel_memory() : this->win_emu.memory).get_region_info(address);
            const auto access = info.permissions.common & memory_permission::all;

            if (!info.is_committed || access == memory_permission::none)
            {
                return entry;
            }

            const auto executable = is_executable(access);

            if (info.permissions.is_copy_on_write())
            {
                protection = executable ? 7 : 5;
            }
            else if (is_writable(access))
            {
                protection = executable ? 6 : 4;
            }
            else
            {
                protection = executable ? 3 : 1;
            }

            pte_address = this->pte_address(address);

            const auto table_directory = kernel_half ? uint64_t{0} : page.directory;

            table_frame = this->frame_of(
                {.directory = table_directory, .address = address & ~(entry_span(2) - 1), .level = 1}
            );
        }
        else
        {
            // The entry that maps a table is where the directory's map of itself shows the table's first entry.
            pte_address = page.address;

            for (uint8_t level = 0; level <= page.level; ++level)
            {
                pte_address = this->pte_address(pte_address);
            }

            if (page.level == 4)
            {
                table_frame = frame;
            }
            else if (page.level == 3)
            {
                table_frame = (page.directory ? page.directory : this->current_directory()) >> 12;
            }
            else
            {
                const auto span = entry_span(static_cast<uint8_t>(page.level + 2));

                table_frame = this->frame_of({
                    .directory = page.directory,
                    .address = page.address & ~(span - 1),
                    .level = static_cast<uint8_t>(page.level + 1),
                });
            }
        }

        put(layout::pte_address, pte_address);
        put(layout::original_pte, protection << layout::protection_shift);
        put(layout::share_count, uint64_t{1});
        put(layout::reference_count, uint16_t{1});
        put(layout::page_state, static_cast<uint8_t>(layout::active_and_valid | layout::cached));
        put(layout::pte_frame, (table_frame & 0xFFFFFFFFFFULL) | layout::pfn_exists);

        return entry;
    }

    void driver_manager::impl::read_pfn_database(uint64_t offset, void* data, size_t size)
    {
        constexpr auto entry_size = kernel::pfn_layout::size;
        auto* out = static_cast<std::byte*>(data);

        while (size)
        {
            const auto within = static_cast<size_t>(offset % entry_size);
            const auto chunk = std::min<size_t>(size, entry_size - within);
            const auto entry = this->pfn_entry(offset / entry_size);

            std::memcpy(out, entry.data() + within, chunk);
            out += chunk;
            offset += chunk;
            size -= chunk;
        }
    }

    // The kernel's code has where the tables are as constants, for the index Windows maps the directory at when the
    // index is not random. The image lists each place in its table of dynamic value relocations (version 1), under
    // the value it is relative to, and Windows moves them while it starts.
    void driver_manager::impl::relocate_paging_values()
    {
        if (!this->real_kernel || !this->ntoskrnl)
        {
            return;
        }

        const auto bases = [](const uint64_t index, const uint64_t pfn_database) {
            const auto ptes = canonical(index << 39);
            const auto pdes = ptes + (index << 30);
            const auto ppes = pdes + (index << 21);
            const auto pxes = ppes + (index << 12);

            return std::array{
                ptes,
                pdes,
                ppes,
                pxes,
                pxes + index * 8,
                pxes + 0xFFF,
                pdes + 0x3FFFFFFF,
                ptes + 0x7FFFFFFFFF,
                pfn_database,
            };
        };

        using defaults = kernel::debugger_data_layout;

        const auto original = bases((defaults::default_pte_base >> 39) & 0x1FF, defaults::default_pfn_database);
        const auto relocated = bases(this->self_map_index, this->pfn_database);

        const auto base = this->ntoskrnl->image_base;
        const auto headers = base + this->read<uint32_t>(base + 0x3C);
        const auto optional_header = headers + 0x18;

        constexpr uint64_t load_config_directory = 112 + 10 * 8;
        const auto load_config = this->read<uint32_t>(optional_header + load_config_directory);

        if (!load_config || this->read<uint32_t>(base + load_config) < 0xE8)
        {
            return;
        }

        const auto table_offset = this->read<uint32_t>(base + load_config + 0xE0);
        const auto table_section = this->read<uint16_t>(base + load_config + 0xE4);

        if (!table_section || table_section > this->read<uint16_t>(headers + 6))
        {
            return;
        }

        const auto section = optional_header + this->read<uint16_t>(headers + 20) + (table_section - 1) * 40ULL;
        const auto table = base + this->read<uint32_t>(section + 12) + table_offset;

        if (this->read<uint32_t>(table) != 1)
        {
            return;
        }

        const auto end = table + 8 + this->read<uint32_t>(table + 4);
        size_t moved = 0;

        for (auto entry = table + 8; entry + 12 <= end;)
        {
            const auto symbol = this->read<uint64_t>(entry);
            const auto blocks = entry + 12;

            entry = blocks + this->read<uint32_t>(entry + 8);

            const auto value = std::ranges::find(original, symbol);

            if (value == original.end())
            {
                continue;
            }

            const auto delta = relocated.at(static_cast<size_t>(value - original.begin())) - symbol;

            for (auto block = blocks; block + 8 <= entry;)
            {
                const auto page = base + this->read<uint32_t>(block);
                const auto block_size = this->read<uint32_t>(block + 4);

                if (block_size < 8)
                {
                    break;
                }

                for (uint64_t offset = 8; offset + 2 <= block_size; offset += 2)
                {
                    // A block of an odd number of places ends with an empty one, which names nothing to move.
                    const auto place = page + (this->read<uint16_t>(block + offset) & 0xFFF);
                    const auto constant = this->read<uint64_t>(place);

                    if (constant - symbol < slot_size)
                    {
                        this->write<uint64_t>(place, constant + delta);
                        ++moved;
                    }
                }

                block += block_size;
            }
        }

        this->log().info(
            "Paging: the directory maps itself at index 0x%X, PteBase 0x%" PRIx64 ", PFN database 0x%" PRIx64
            " (%zu places in the kernel's code)\n",
            this->self_map_index,
            this->pte_base,
            this->pfn_database,
            moved
        );
    }
}
