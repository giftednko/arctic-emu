#include "uefi_internal.hpp"

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <fstream>

namespace sogen
{
    namespace
    {
        constexpr uint64_t stub_size = 16;
        constexpr uint64_t stub_pages = 4;
        constexpr uint64_t stack_pages = 0x80;
        constexpr uint64_t pool_chunk_pages = 0x40;

        constexpr uint16_t machine_x64 = 0x8664;
        constexpr uint16_t optional_magic_64 = 0x20B;
        constexpr uint16_t subsystem_efi_application = 10;
        constexpr uint16_t subsystem_efi_boot_service_driver = 11;
        constexpr uint16_t subsystem_efi_runtime_driver = 12;
        constexpr uint16_t subsystem_efi_rom = 13;
        constexpr uint16_t subsystem_windows_boot_application = 16;

        constexpr uint32_t section_executable = 0x20000000;

        uint64_t pages_of(const uint64_t size)
        {
            return (size + uefi::page_size - 1) / uefi::page_size;
        }

        template <typename T>
        bool read_at(const std::span<const std::byte> data, const uint64_t offset, T& value)
        {
            if (offset > data.size() || data.size() - offset < sizeof(T))
            {
                return false;
            }
            std::memcpy(&value, data.data() + offset, sizeof(T));
            return true;
        }

        template <typename T>
        T value_at(const std::span<const std::byte> data, const uint64_t offset)
        {
            T value{};
            if (!read_at(data, offset, value))
            {
                throw std::runtime_error("The image is cut short");
            }
            return value;
        }

        std::vector<std::byte> read_file(const std::filesystem::path& file)
        {
            std::ifstream stream(uefi::openable(file), std::ios::binary);
            if (!stream)
            {
                throw std::runtime_error("Cannot open " + file.string());
            }
            const std::vector<char> bytes{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
            std::vector<std::byte> data(bytes.size());
            std::memcpy(data.data(), bytes.data(), bytes.size());
            return data;
        }

        std::optional<uint16_t> subsystem_of(const std::span<const std::byte> data)
        {
            uint32_t header{};
            uint32_t signature{};
            uint16_t magic{};
            uint16_t subsystem{};
            if (!read_at(data, 0x3C, header) || !read_at(data, header, signature) || signature != 0x00004550 ||
                !read_at(data, uint64_t{header} + 24, magic) || magic != optional_magic_64 ||
                !read_at(data, uint64_t{header} + 24 + 68, subsystem))
            {
                return std::nullopt;
            }
            return subsystem;
        }

        bool is_efi_subsystem(const uint16_t subsystem)
        {
            return subsystem >= subsystem_efi_application && subsystem <= subsystem_efi_rom;
        }

        std::string_view memory_type_name(const uefi::memory_type type)
        {
            constexpr std::array<std::string_view, uefi::memory_type_count> names{
                "ReservedMemoryType",
                "LoaderCode",
                "LoaderData",
                "BootServicesCode",
                "BootServicesData",
                "RuntimeServicesCode",
                "RuntimeServicesData",
                "ConventionalMemory",
                "UnusableMemory",
                "ACPIReclaimMemory",
                "ACPIMemoryNVS",
                "MemoryMappedIO",
                "MemoryMappedIOPortSpace",
                "PalCode",
                "PersistentMemory",
            };
            const auto index = static_cast<uint32_t>(type);
            return index < names.size() ? names[index] : std::string_view{"memory of a type of the program's own"};
        }

        using uefi::hex;
    }

    namespace uefi
    {
        std::string hex(const uint64_t value)
        {
            std::array<char, 32> buffer{};
            snprintf(buffer.data(), buffer.size(), "0x%" PRIx64, value);
            return buffer.data();
        }

        uint32_t crc32(const std::span<const std::byte> data, const uint32_t seed)
        {
            static const auto table = [] {
                std::array<uint32_t, 256> entries{};
                for (uint32_t i = 0; i < entries.size(); ++i)
                {
                    auto value = i;
                    for (int bit = 0; bit < 8; ++bit)
                    {
                        value = (value & 1) != 0 ? 0xEDB88320U ^ (value >> 1) : value >> 1;
                    }
                    entries[i] = value;
                }
                return entries;
            }();

            auto crc = ~seed;
            for (const auto byte : data)
            {
                crc = table[(crc ^ static_cast<uint8_t>(byte)) & 0xFF] ^ (crc >> 8);
            }
            return ~crc;
        }

        std::string to_utf8(const std::u16string_view text)
        {
            std::string result{};
            for (size_t i = 0; i < text.size(); ++i)
            {
                uint32_t code = text[i];
                if (code >= 0xD800 && code < 0xDC00 && i + 1 < text.size() && text[i + 1] >= 0xDC00 && text[i + 1] < 0xE000)
                {
                    code = 0x10000 + ((code - 0xD800) << 10) + (text[++i] - 0xDC00);
                }

                if (code < 0x80)
                {
                    result.push_back(static_cast<char>(code));
                }
                else if (code < 0x800)
                {
                    result.push_back(static_cast<char>(0xC0 | (code >> 6)));
                    result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                }
                else if (code < 0x10000)
                {
                    result.push_back(static_cast<char>(0xE0 | (code >> 12)));
                    result.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                    result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                }
                else
                {
                    result.push_back(static_cast<char>(0xF0 | (code >> 18)));
                    result.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
                    result.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                    result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                }
            }
            return result;
        }

        std::u16string to_utf16(const std::string_view text)
        {
            std::u16string result{};
            for (size_t i = 0; i < text.size();)
            {
                const auto lead = static_cast<uint8_t>(text[i]);
                size_t length = 1;
                if (lead >= 0x80)
                {
                    length = lead < 0xE0 ? 2 : 3;
                    length += lead >= 0xF0 ? 1 : 0;
                }
                if (i + length > text.size())
                {
                    break;
                }

                uint32_t code = length == 1 ? lead : lead & (0xFFU >> (length + 1));
                for (size_t k = 1; k < length; ++k)
                {
                    code = (code << 6) | (static_cast<uint8_t>(text[i + k]) & 0x3F);
                }
                i += length;

                if (code >= 0x10000)
                {
                    code -= 0x10000;
                    result.push_back(static_cast<char16_t>(0xD800 + (code >> 10)));
                    result.push_back(static_cast<char16_t>(0xDC00 + (code & 0x3FF)));
                }
                else
                {
                    result.push_back(static_cast<char16_t>(code));
                }
            }
            return result;
        }

        std::string format_guid(const guid& id)
        {
            std::array<char, 64> buffer{};
            snprintf(buffer.data(), buffer.size(), "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X", id.data1, id.data2, id.data3,
                     id.data4[0], id.data4[1], id.data4[2], id.data4[3], id.data4[4], id.data4[5], id.data4[6], id.data4[7]);
            return buffer.data();
        }

        std::string name_of(const guid& id)
        {
            const auto known = known_name(id);
            return known.empty() ? format_guid(id) : std::string{known};
        }

        time to_time(const std::chrono::system_clock::time_point point)
        {
            const auto day = std::chrono::floor<std::chrono::days>(point);
            const std::chrono::year_month_day date{day};
            const std::chrono::hh_mm_ss clock{std::chrono::floor<std::chrono::seconds>(point - day)};

            time result{};
            result.year = static_cast<uint16_t>(static_cast<int>(date.year()));
            result.month = static_cast<uint8_t>(static_cast<unsigned>(date.month()));
            result.day = static_cast<uint8_t>(static_cast<unsigned>(date.day()));
            result.hour = static_cast<uint8_t>(clock.hours().count());
            result.minute = static_cast<uint8_t>(clock.minutes().count());
            result.second = static_cast<uint8_t>(clock.seconds().count());
            return result;
        }
    }

    namespace
    {
        std::optional<uint16_t> subsystem_of_file(const std::filesystem::path& file)
        {
            std::ifstream stream(uefi::openable(file), std::ios::binary);
            if (!stream)
            {
                return std::nullopt;
            }

            std::vector<char> head(0x1000);
            stream.read(head.data(), static_cast<std::streamsize>(head.size()));
            head.resize(static_cast<size_t>(stream.gcount()));
            return subsystem_of(std::as_bytes(std::span{head}));
        }
    }

    bool is_efi_image(const std::filesystem::path& file)
    {
        const auto subsystem = subsystem_of_file(file);
        return subsystem && is_efi_subsystem(*subsystem);
    }

    bool is_windows_boot_application(const std::filesystem::path& file)
    {
        return subsystem_of_file(file) == subsystem_windows_boot_application;
    }

    std::string uefi_observation::describe() const
    {
        switch (this->what)
        {
        case kind::service_replaced:
            return this->actor + " replaced " + this->target + ": it leads to " + this->value_location + " now";
        case kind::image_patched:
            return this->actor + " wrote " + std::to_string(this->size) + " byte" + (this->size == 1 ? "" : "s") + " into " + this->target;
        case kind::table_changed:
            return this->actor + " changed " + this->target + " to " + hex(this->value);
        case kind::runtime_memory_allocated:
            return this->actor + " allocated " + hex(this->size) + " bytes of " + this->target + " at " + hex(this->address) +
                   ", which outlive the boot services";
        case kind::variable_written:
            return this->actor + (this->size == 0 ? " deleted the variable " : " wrote the variable ") + this->target +
                   (this->size == 0 ? "" : " (" + std::to_string(this->size) + " bytes)");
        case kind::image_loaded:
            return this->actor + " loaded the image " + this->target + " at " + hex(this->address);
        case kind::boot_services_exited:
            return this->actor + " called ExitBootServices";
        case kind::interrupt_vector_set:
            return this->actor + " set the handler of " + this->target;
        case kind::disk_written:
            return this->actor + " wrote " + std::to_string(this->size) + " sector" + (this->size == 1 ? "" : "s") + " of " + this->target +
                   " from sector " + std::to_string(this->address) + " on";
        }
        return {};
    }

    // --[ Memory ]----------------------------------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::allocate_pages(const uefi::memory_type type, const uint64_t pages, const uint32_t how,
                                                 const uint64_t address)
    {
        if (pages == 0 || pages > (this->ram_top - this->ram_base) / uefi::page_size)
        {
            return 0;
        }

        const auto size = pages * uefi::page_size;
        const auto is_free = [&](const uint64_t start) {
            if (start < this->ram_base || start + size > this->ram_top)
            {
                return false;
            }
            const auto next = this->regions.lower_bound(start);
            if (next != this->regions.end() && next->first < start + size)
            {
                return false;
            }
            if (next == this->regions.begin())
            {
                return true;
            }
            const auto previous = std::prev(next);
            return previous->first + previous->second.pages * uefi::page_size <= start;
        };

        uint64_t start{};
        if (how == uefi::allocate_address)
        {
            if ((address & (uefi::page_size - 1)) != 0 || !is_free(address))
            {
                return 0;
            }
            start = address;
        }
        else
        {
            // From the top down, as firmware hands memory out: the highest free range that fits, below the limit.
            auto limit = this->ram_top;
            if (how == uefi::allocate_max_address && address + 1 < limit)
            {
                limit = (address + 1) & ~(uefi::page_size - 1);
            }

            auto gap_end = this->ram_top;
            for (auto region = this->regions.rbegin();; ++region)
            {
                const auto last = region == this->regions.rend();
                const auto gap_start = last ? this->ram_base : region->first + region->second.pages * uefi::page_size;
                const auto end = std::min(gap_end, limit);
                if (end >= gap_start && end - gap_start >= size)
                {
                    start = end - size;
                    break;
                }
                if (last)
                {
                    break;
                }
                gap_end = region->first;
            }

            if (start == 0 || !is_free(start))
            {
                return 0;
            }
        }

        // The memory is there whether it is handed out or not. What is handed out is empty.
        const std::vector<std::byte> zeros(static_cast<size_t>(std::min<uint64_t>(size, 0x100000)));
        for (uint64_t done = 0; done < size; done += zeros.size())
        {
            this->emu.write_memory(start + done, zeros.data(), static_cast<size_t>(std::min<uint64_t>(zeros.size(), size - done)));
        }
        this->regions[start] = region{.pages = pages, .type = type};
        ++this->map_key;
        return start;
    }

    bool uefi_emulator::impl::free_pages(const uint64_t address, const uint64_t pages)
    {
        const auto entry = this->regions.find(address);
        if (entry == this->regions.end() || pages == 0 || pages > entry->second.pages || entry->second.fixed)
        {
            return false;
        }

        const auto size = pages * uefi::page_size;
        const auto rest = entry->second;
        this->regions.erase(entry);
        if (rest.pages > pages)
        {
            this->regions[address + size] = region{.pages = rest.pages - pages, .type = rest.type};
        }

        ++this->map_key;
        return true;
    }

    uint64_t uefi_emulator::impl::allocate_pool(const uefi::memory_type type, const uint64_t size)
    {
        const auto needed = std::max<uint64_t>((size + 15) & ~uint64_t{15}, 16);
        if (needed >= pool_chunk_pages * uefi::page_size / 2)
        {
            const auto address = this->allocate_pages(type, pages_of(needed));
            if (address != 0)
            {
                this->pool[address] = pool_block{.size = size, .type = type, .own_pages = true};
            }
            return address;
        }

        auto& chunk = this->pool_chunks[type];
        if (chunk.next + needed > chunk.end)
        {
            const auto start = this->allocate_pages(type, pool_chunk_pages);
            if (start == 0)
            {
                return 0;
            }
            chunk = pool_chunk{.next = start, .end = start + pool_chunk_pages * uefi::page_size};
        }

        const auto address = chunk.next;
        chunk.next += needed;
        this->pool[address] = pool_block{.size = size, .type = type};
        return address;
    }

    bool uefi_emulator::impl::free_pool(const uint64_t address)
    {
        const auto entry = this->pool.find(address);
        if (entry == this->pool.end())
        {
            return false;
        }

        // Only a block that has pages of its own gives them back; the small ones stay where they were cut.
        if (const auto region = this->regions.find(address); entry->second.own_pages && region != this->regions.end())
        {
            this->free_pages(address, region->second.pages);
        }
        this->pool.erase(entry);
        return true;
    }

    uint64_t uefi_emulator::impl::allocate_firmware(const uint64_t size, const uefi::memory_type type)
    {
        const auto address = this->allocate_pool(type, size);
        if (address == 0)
        {
            throw std::runtime_error("The firmware has no memory left");
        }

        const std::vector<std::byte> zeros(static_cast<size_t>(size));
        this->emu.write_memory(address, zeros.data(), zeros.size());
        return address;
    }

    std::optional<uint64_t> uefi_emulator::impl::translate(const uint64_t address) const
    {
        constexpr uint64_t present = 1;
        constexpr uint64_t large_page = 0x80;
        constexpr uint64_t address_mask = 0x000FFFFFFFFFF000ULL;
        auto table = this->emu.reg<uint64_t>(x86_register::cr3) & address_mask;
        for (int level = 3; level >= 0; --level)
        {
            uint64_t entry{};
            const auto index = (address >> (12 + 9 * level)) & 0x1FF;
            if (!this->try_read(table + index * 8, entry) || (entry & present) == 0)
            {
                return std::nullopt;
            }
            if (level == 0 || (level < 3 && (entry & large_page) != 0))
            {
                const auto page_mask = (uint64_t{1} << (12 + 9 * level)) - 1;
                return (entry & address_mask & ~page_mask) | (address & page_mask);
            }
            table = entry & address_mask;
        }
        return std::nullopt;
    }

    std::string uefi_emulator::impl::describe_translation(const uint64_t address) const
    {
        constexpr uint64_t present = 1;
        constexpr uint64_t large_page = 0x80;
        constexpr uint64_t address_mask = 0x000FFFFFFFFFF000ULL;
        std::string text{};
        auto table = this->emu.reg<uint64_t>(x86_register::cr3) & address_mask;
        for (int level = 3; level >= 0; --level)
        {
            uint64_t entry{};
            if (!this->try_read(table + ((address >> (12 + 9 * level)) & 0x1FF) * 8, entry))
            {
                return text + " (a table at " + hex(table) + " is no memory)";
            }
            text += (text.empty() ? "" : ", ") + hex(entry);
            if ((entry & present) == 0 || level == 0 || (level < 3 && (entry & large_page) != 0))
            {
                break;
            }
            table = entry & address_mask;
        }
        return text;
    }

    bool uefi_emulator::impl::read_virtual(uint64_t address, std::span<uint8_t> data) const
    {
        while (!data.empty())
        {
            const auto physical = this->translate(address);
            const auto part = std::min<uint64_t>(data.size(), uefi::page_size - (address & (uefi::page_size - 1)));
            if (!physical || !this->emu.try_read_memory(*physical, data.data(), static_cast<size_t>(part)))
            {
                return false;
            }
            address += part;
            data = data.subspan(static_cast<size_t>(part));
        }
        return true;
    }

    std::u16string uefi_emulator::impl::read_string(const uint64_t address, const size_t max_length) const
    {
        std::u16string text{};
        if (address == 0)
        {
            return text;
        }

        for (size_t i = 0; i < max_length; ++i)
        {
            char16_t unit{};
            if (!this->try_read(address + i * sizeof(char16_t), unit) || unit == 0)
            {
                break;
            }
            text.push_back(unit);
        }
        return text;
    }

    uint64_t uefi_emulator::impl::write_string(const std::u16string_view text, const uefi::memory_type type)
    {
        const auto address = this->allocate_firmware((text.size() + 1) * sizeof(char16_t), type);
        this->emu.write_memory(address, text.data(), text.size() * sizeof(char16_t));
        return address;
    }

    // --[ Services ]--------------------------------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::call::arg(const size_t index) const
    {
        constexpr std::array registers{x86_register::rcx, x86_register::rdx, x86_register::r8, x86_register::r9};
        if (index < registers.size())
        {
            return this->firmware.emu.reg<uint64_t>(registers[index]);
        }

        // Behind the return address and the four slots the caller keeps for the callee.
        const auto stack = this->firmware.emu.read_stack_pointer();
        return this->firmware.read<uint64_t>(stack + 0x28 + (index - registers.size()) * 8);
    }

    std::string uefi_emulator::impl::call::caller() const
    {
        return this->firmware.describe_address(this->return_address);
    }

    uint64_t uefi_emulator::impl::add_service(std::string name, handler function)
    {
        if (this->services.size() >= this->stub_capacity)
        {
            throw std::runtime_error("The firmware has no room for another service");
        }

        const auto address = this->stub_base + this->services.size() * stub_size;
        this->services.push_back(service{.name = std::move(name), .function = std::move(function)});
        return address;
    }

    void uefi_emulator::impl::fill_table(const uint64_t table, const uint64_t first_slot, const std::string_view table_name,
                                         const std::span<const std::string_view> names, const std::map<std::string_view, handler>& handlers)
    {
        for (size_t i = 0; i < names.size(); ++i)
        {
            const auto name = std::string{table_name} + "." + std::string{names[i]};
            const auto found = handlers.find(names[i]);
            auto function = found != handlers.end() ? found->second : handler{[this, name](call& c) {
                this->log.warn("%s is not implemented, called from %s\n", name.c_str(), c.caller().c_str());
                return uefi::unsupported;
            }};
            this->write<uint64_t>(table + first_slot + i * 8, this->add_service(name, std::move(function)));
        }
        this->watch_pointers(table, first_slot + names.size() * 8, table_name, first_slot, names);
    }

    instruction_hook_continuation uefi_emulator::impl::dispatch()
    {
        const auto address = this->emu.read_instruction_pointer();
        if (address == this->return_stub)
        {
            if (this->frames.empty())
            {
                this->fail("The program returned to the firmware without having been called");
                return instruction_hook_continuation::skip_instruction;
            }

            auto current = std::move(this->frames.back());
            this->frames.pop_back();
            const auto result = this->emu.reg<uint64_t>(x86_register::rax);
            this->emu.restore_registers(current.registers);
            current.on_return(result);
            return instruction_hook_continuation::finalized_instruction_pointer;
        }

        const auto offset = address - this->stub_base;
        if (address < this->stub_base || offset % stub_size != 0 || offset / stub_size >= this->services.size())
        {
            // No service of the firmware: the instruction of a system that has a kernel of its own, or of a program
            // that finds the processor's system calls off.
            this->emu.run_system_call();
            return instruction_hook_continuation::run_instruction;
        }

        const auto& target = this->services[offset / stub_size];
        call current{.firmware = *this, .stub = address, .return_address = this->read<uint64_t>(this->emu.read_stack_pointer())};
        // The first calls of a service from a place are logged each, and then every time their number doubles.
        constexpr uint64_t logged_each = 16;
        const auto count = ++this->call_counts[{address, current.return_address}];
        if (count <= logged_each)
        {
            this->calls.push_back(target.name);
            this->log.print(color::dark_gray, "UEFI %s called from %s\n", target.name.c_str(), current.caller().c_str());
        }
        else if ((count & (count - 1)) == 0)
        {
            this->log.print(color::dark_gray, "UEFI %s called from %s, for the %" PRIu64 "th time\n", target.name.c_str(),
                            current.caller().c_str(), count);
        }

        uefi::status result{};
        try
        {
            result = target.function(current);
        }
        catch (const std::exception& e)
        {
            this->fail(target.name + ": " + e.what());
            return instruction_hook_continuation::skip_instruction;
        }

        if (current.deferred)
        {
            return instruction_hook_continuation::finalized_instruction_pointer;
        }

        this->emu.reg(x86_register::rax, result);
        return instruction_hook_continuation::skip_instruction;
    }

    void uefi_emulator::impl::call_guest(const uint64_t function, const std::span<const uint64_t> arguments,
                                         std::function<void(uint64_t)> on_return, const uint64_t image)
    {
        this->frames.push_back(frame{.registers = this->emu.save_registers(), .on_return = std::move(on_return), .image = image});

        constexpr std::array registers{x86_register::rcx, x86_register::rdx, x86_register::r8, x86_register::r9};
        const auto on_stack = arguments.size() > registers.size() ? arguments.size() - registers.size() : 0;
        auto stack = (this->emu.read_stack_pointer() - 0x80) & ~uint64_t{15};
        stack -= (0x20 + on_stack * 8 + 15) & ~uint64_t{15};
        for (size_t i = 0; i < on_stack; ++i)
        {
            this->write<uint64_t>(stack + 0x20 + i * 8, arguments[registers.size() + i]);
        }
        for (size_t i = 0; i < registers.size(); ++i)
        {
            this->emu.reg(registers[i], i < arguments.size() ? arguments[i] : uint64_t{0});
        }

        stack -= 8;
        this->write<uint64_t>(stack, this->return_stub);
        this->emu.reg(x86_register::rsp, stack);
        this->emu.reg(x86_register::rip, function);
    }

    void uefi_emulator::impl::finish_service(const uefi::status result)
    {
        this->emu.reg(x86_register::rax, result);
        // Behind the trap of the service is its return.
        this->emu.reg(x86_register::rip, this->emu.read_instruction_pointer() + 2);
    }

    // --[ Tables ]----------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::update_crc(const uint64_t table)
    {
        const auto size = this->read<uint32_t>(table + uefi::table_header::header_size);
        this->write<uint32_t>(table + uefi::table_header::crc32, 0);
        std::vector<std::byte> bytes(size);
        this->emu.read_memory(table, bytes.data(), bytes.size());
        this->write<uint32_t>(table + uefi::table_header::crc32, uefi::crc32(bytes));
    }

    void uefi_emulator::impl::build_tables()
    {
        const auto header = [this](const uint64_t table, const uint64_t signature, const uint64_t size) {
            this->write<uint64_t>(table + uefi::table_header::signature, signature);
            this->write<uint32_t>(table + uefi::table_header::revision, uefi::specification_revision);
            this->write<uint32_t>(table + uefi::table_header::header_size, static_cast<uint32_t>(size));
        };

        this->system_table = this->allocate_firmware(uefi::system_table::size, uefi::runtime_services_data);
        this->boot_services = this->allocate_firmware(uefi::boot_services::size, uefi::boot_services_data);
        this->runtime_services = this->allocate_firmware(uefi::runtime_services::size, uefi::runtime_services_data);

        header(this->system_table, uefi::system_table::signature, uefi::system_table::size);
        header(this->boot_services, uefi::boot_services::signature, uefi::boot_services::size);
        header(this->runtime_services, uefi::runtime_services::signature, uefi::runtime_services::size);

        std::map<std::string_view, handler> boot{};
        this->register_boot_services(boot);
        this->fill_table(this->boot_services, uefi::boot_services::first_service, "BootServices", uefi::boot_services::names, boot);

        std::map<std::string_view, handler> runtime{};
        this->register_runtime_services(runtime);
        this->fill_table(this->runtime_services, uefi::runtime_services::first_service, "RuntimeServices", uefi::runtime_services::names,
                         runtime);

        this->build_console();
        this->build_graphics();

        this->write<uint64_t>(this->system_table + uefi::system_table::firmware_vendor,
                              this->write_string(u"EDK II", uefi::runtime_services_data));
        this->write<uint32_t>(this->system_table + uefi::system_table::firmware_revision, 0x00010000);
        this->write<uint64_t>(this->system_table + uefi::system_table::runtime_services, this->runtime_services);
        this->write<uint64_t>(this->system_table + uefi::system_table::boot_services, this->boot_services);

        constexpr std::array<std::pair<uint64_t, std::string_view>, 8> fields{{
            {uefi::system_table::console_in_handle, "ConsoleInHandle"},
            {uefi::system_table::con_in, "ConIn"},
            {uefi::system_table::console_out_handle, "ConsoleOutHandle"},
            {uefi::system_table::con_out, "ConOut"},
            {uefi::system_table::std_err, "StdErr"},
            {uefi::system_table::runtime_services, "RuntimeServices"},
            {uefi::system_table::boot_services, "BootServices"},
            {uefi::system_table::configuration_table, "ConfigurationTable"},
        }};
        for (const auto& [offset, name] : fields)
        {
            this->watch_field(this->system_table + offset, "SystemTable." + std::string{name});
        }
        this->watch_pointers(this->system_table, uefi::system_table::size, {}, 0, {});

        this->update_crc(this->boot_services);
        this->update_crc(this->runtime_services);
        this->update_crc(this->system_table);
    }

    // --[ Handles and protocols ]-------------------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::create_handle()
    {
        const auto handle = this->allocate_firmware(0x10);
        this->handles[handle] = {};
        this->handle_order.push_back(handle);
        return handle;
    }

    uefi::status uefi_emulator::impl::install_protocol(uint64_t& handle, const uefi::guid& protocol, const uint64_t interface)
    {
        if (handle == 0)
        {
            handle = this->create_handle();
        }

        const auto entry = this->handles.find(handle);
        if (entry == this->handles.end() || this->find_protocol(handle, protocol))
        {
            return uefi::invalid_parameter;
        }

        entry->second.emplace_back(protocol, interface);
        for (const auto& notify : this->protocol_notifies)
        {
            if (notify.protocol == protocol)
            {
                this->signal_event(notify.event);
            }
        }
        return uefi::success;
    }

    uefi::status uefi_emulator::impl::uninstall_protocol(const uint64_t handle, const uefi::guid& protocol, const uint64_t interface)
    {
        const auto entry = this->handles.find(handle);
        if (entry == this->handles.end())
        {
            return uefi::invalid_parameter;
        }

        const auto installed = std::ranges::find_if(entry->second, [&](const auto& item) { return item.first == protocol; });
        if (installed == entry->second.end() || installed->second != interface)
        {
            return uefi::not_found;
        }

        entry->second.erase(installed);
        if (entry->second.empty())
        {
            this->handles.erase(entry);
            std::erase(this->handle_order, handle);
        }
        return uefi::success;
    }

    std::optional<uint64_t> uefi_emulator::impl::find_protocol(const uint64_t handle, const uefi::guid& protocol) const
    {
        const auto entry = this->handles.find(handle);
        if (entry == this->handles.end())
        {
            return std::nullopt;
        }

        const auto installed = std::ranges::find_if(entry->second, [&](const auto& item) { return item.first == protocol; });
        return installed == entry->second.end() ? std::nullopt : std::optional{installed->second};
    }

    std::vector<uint64_t> uefi_emulator::impl::handles_with(const uefi::guid& protocol) const
    {
        std::vector<uint64_t> result{};
        for (const auto handle : this->handle_order)
        {
            if (this->find_protocol(handle, protocol))
            {
                result.push_back(handle);
            }
        }
        return result;
    }

    // --[ Images ]----------------------------------------------------------------------------------------------------

    uefi_emulator::impl::image* uefi_emulator::impl::find_image(const uint64_t handle)
    {
        const auto found = std::ranges::find_if(this->images, [&](const auto& entry) { return entry->handle == handle; });
        return found == this->images.end() ? nullptr : found->get();
    }

    uefi_emulator::impl::image* uefi_emulator::impl::find_image_by_address(const uint64_t address)
    {
        const auto found = std::ranges::find_if(
            this->images, [&](const auto& entry) { return address >= entry->base && address - entry->base < entry->size; });
        return found == this->images.end() ? nullptr : found->get();
    }

    std::string uefi_emulator::impl::describe_address(const uint64_t address)
    {
        if (const auto* owner_image = this->find_image_by_address(address))
        {
            return owner_image->name + "+" + hex(address - owner_image->base);
        }

        if (address >= this->stub_base && address - this->stub_base < this->services.size() * stub_size)
        {
            return "the firmware's " + this->services[(address - this->stub_base) / stub_size].name;
        }

        // The address is one of the program's, behind whatever page tables it has loaded.
        const auto physical = this->translate(address);
        if (!physical)
        {
            return hex(address);
        }

        // What the firmware handed out has a type, and an image in it begins no lower than it does. A system that
        // has the machine to itself puts its images wherever it likes.
        const region* handed_out{};
        uint64_t lowest{};
        if (auto found = this->regions.upper_bound(*physical); found != this->regions.begin())
        {
            --found;
            if (*physical - found->first < found->second.pages * uefi::page_size)
            {
                handed_out = &found->second;
                lowest = *physical == address ? found->first : 0;
            }
        }
        if (auto mapped = this->describe_mapped_image(address, lowest))
        {
            return std::move(*mapped);
        }
        return handed_out ? hex(address) + " (" + std::string{memory_type_name(handed_out->type)} + ")" : hex(address);
    }

    // A boot manager maps the loader it starts by itself, and a loader the kernel and its drivers: the firmware never
    // hears of these images. Their headers lie in front of their code, at the addresses the program's page tables
    // give them, and the record of the debug directory names the file of the symbols, which is how an image is called
    // here.
    std::optional<std::string> uefi_emulator::impl::describe_mapped_image(const uint64_t address, const uint64_t lowest)
    {
        const auto known = this->mapped_images.upper_bound(address);
        if (known != this->mapped_images.begin())
        {
            const auto& [base, image] = *std::prev(known);
            if (address - base < image.first)
            {
                return image.second + "+" + hex(address - base);
            }
        }

        // A page that had no image in front of it is not looked at again for a while: the search is long, and a
        // stack is full of addresses that belong to none.
        constexpr uint64_t forgotten_after = 1'000'000'000;
        const auto asked = address & ~(uefi::page_size - 1);
        if (this->executed - this->imageless_since >= forgotten_after)
        {
            this->imageless_pages.clear();
            this->imageless_since = this->executed;
        }
        if (this->imageless_pages.contains(asked))
        {
            return std::nullopt;
        }
        const auto none = [this, asked] {
            this->imageless_pages.insert(asked);
            return std::optional<std::string>{};
        };

        constexpr uint64_t most_pages = 0x4000;
        auto page = asked;
        for (uint64_t i = 0; i < most_pages && page >= lowest; ++i, page -= uefi::page_size)
        {
            uint16_t magic{};
            uint32_t headers{};
            uint32_t signature{};
            uint32_t size{};
            // An image has pages that are not there - what it discarded, what was taken out of memory - so a page
            // that is missing does not end the search.
            if (!this->try_read_virtual(page, magic))
            {
                if (page == 0)
                {
                    return none();
                }
                continue;
            }
            if (magic != 0x5A4D || !this->try_read_virtual(page + 0x3C, headers) || headers >= uefi::page_size - 0x100 ||
                !this->try_read_virtual(page + headers, signature) || signature != 0x00004550 ||
                !this->try_read_virtual(page + headers + 24 + 56, size))
            {
                if (page == 0)
                {
                    return none();
                }
                continue;
            }
            if (address - page >= size)
            {
                return none();
            }

            // The CodeView record: "RSDS", a GUID, an age, and the path of the symbol file.
            std::string name{"an image"};
            uint32_t debug{};
            uint32_t debug_size{};
            constexpr uint32_t debug_directory = 6;
            constexpr uint32_t codeview = 2;
            if (this->try_read_virtual(page + headers + 24 + 112 + debug_directory * 8, debug) &&
                this->try_read_virtual(page + headers + 24 + 112 + debug_directory * 8 + 4, debug_size))
            {
                for (uint32_t entry = 0; debug != 0 && entry + 28 <= debug_size; entry += 28)
                {
                    uint32_t type{};
                    uint32_t record{};
                    uint32_t record_signature{};
                    if (!this->try_read_virtual(page + debug + entry + 12, type) || type != codeview ||
                        !this->try_read_virtual(page + debug + entry + 20, record) ||
                        !this->try_read_virtual(page + record, record_signature) || record_signature != 0x53445352)
                    {
                        continue;
                    }

                    std::string path{};
                    for (uint64_t at = page + record + 24; path.size() < 260; ++at)
                    {
                        char c{};
                        if (!this->try_read_virtual(at, c) || c == 0)
                        {
                            break;
                        }
                        path.push_back(c);
                    }
                    const auto file = path.substr(path.find_last_of("\\/") == std::string::npos ? 0 : path.find_last_of("\\/") + 1);
                    if (!file.empty())
                    {
                        name = file.substr(0, file.rfind('.'));
                    }
                    break;
                }
            }

            this->mapped_images[page] = {size, name};
            this->imageless_pages.clear();
            this->watch_places_in(name, page);
            this->log.info("UEFI: there is an image in memory that was not loaded through the firmware: %s at %s\n", name.c_str(),
                           hex(page).c_str());
            return name + "+" + hex(address - page);
        }
        return none();
    }

    // The registers, and what the arguments of a function point at where they point at memory.
    std::string uefi_emulator::impl::describe_registers()
    {
        constexpr std::array<std::pair<std::string_view, x86_register>, 16> registers{{
            {"rax", x86_register::rax},
            {"rbx", x86_register::rbx},
            {"rcx", x86_register::rcx},
            {"rdx", x86_register::rdx},
            {"rsi", x86_register::rsi},
            {"rdi", x86_register::rdi},
            {"rbp", x86_register::rbp},
            {"rsp", x86_register::rsp},
            {"r8", x86_register::r8},
            {"r9", x86_register::r9},
            {"r10", x86_register::r10},
            {"r11", x86_register::r11},
            {"r12", x86_register::r12},
            {"r13", x86_register::r13},
            {"r14", x86_register::r14},
            {"r15", x86_register::r15},
        }};
        std::string values{};
        for (const auto& [name, id] : registers)
        {
            values += " " + std::string{name} + "=" + hex(this->emu.reg<uint64_t>(id));
        }
        // The address space the processor is in says whose code this is, where a system runs many programs.
        values += " cr3=" + hex(this->emu.reg<uint64_t>(x86_register::cr3));
        for (const auto& [name, id] : registers)
        {
            for (const auto& [base, offset] : this->settings.watch_also)
            {
                std::array<uint8_t, 8> raw{};
                const auto address = this->emu.reg<uint64_t>(id) + static_cast<uint64_t>(offset);
                if (base == id && this->read_virtual(address, raw))
                {
                    uint64_t value{};
                    std::memcpy(&value, raw.data(), sizeof(value));
                    values += " [" + std::string{name} +
                              (offset < 0 ? "-" + hex(static_cast<uint64_t>(-offset)) : "+" + hex(static_cast<uint64_t>(offset))) +
                              "]=" + hex(value);
                }
            }
        }
        for (const auto& chain : this->settings.watch_text)
        {
            auto pointer = this->emu.reg<uint64_t>(chain.base);
            auto label = std::string{std::ranges::find(registers, chain.base, &std::pair<std::string_view, x86_register>::second)->first};
            auto whole = true;
            for (const auto offset : chain.offsets)
            {
                std::array<uint8_t, 8> raw{};
                if (!this->read_virtual(pointer + static_cast<uint64_t>(offset), raw))
                {
                    whole = false;
                    break;
                }
                std::memcpy(&pointer, raw.data(), sizeof(pointer));
                label += offset < 0 ? "-" + hex(static_cast<uint64_t>(-offset)) : "+" + hex(static_cast<uint64_t>(offset));
            }
            const auto printable = [](const uint8_t byte) { return byte >= 0x20 && byte < 0x7F; };
            std::array<uint8_t, 2> start{};
            if (!whole || !this->read_virtual(pointer, start) || !printable(start[0]))
            {
                continue;
            }
            constexpr size_t longest = 260;
            const auto wide = start[1] == 0;
            std::string text{};
            for (auto at = pointer; text.size() < longest; at += wide ? 2 : 1)
            {
                std::array<uint8_t, 1> character{};
                if (!this->read_virtual(at, character) || !printable(character[0]))
                {
                    break;
                }
                text.push_back(static_cast<char>(character[0]));
            }
            values += " " + label + "=\"" + text + "\"";
        }

        // What the arguments of a function point at, where they point at memory: the four in registers, and
        // the four behind them on the stack as they lie at the function's first instruction.
        std::vector<std::pair<std::string, uint64_t>> arguments{
            {"rcx", this->emu.reg<uint64_t>(x86_register::rcx)},
            {"rdx", this->emu.reg<uint64_t>(x86_register::rdx)},
            {"r8", this->emu.reg<uint64_t>(x86_register::r8)},
            {"r9", this->emu.reg<uint64_t>(x86_register::r9)},
        };
        for (uint64_t slot = 0x28; slot <= 0x40; slot += 8)
        {
            std::array<uint8_t, 8> raw{};
            if (this->read_virtual(this->emu.read_stack_pointer() + slot, raw))
            {
                uint64_t value{};
                std::memcpy(&value, raw.data(), sizeof(value));
                arguments.emplace_back("rsp+" + hex(slot), value);
                values += " rsp+" + hex(slot) + "=" + hex(value);
            }
        }
        for (const auto& [name, value] : arguments)
        {
            constexpr uint64_t fewest = 8;
            constexpr uint64_t most = 4096;
            std::vector<uint8_t> bytes(static_cast<size_t>(std::clamp(this->settings.watch_bytes, fewest, most)));
            if (!this->read_virtual(value, bytes))
            {
                // What is there of it, where the memory ends before it does.
                bytes.resize(fewest);
                if (!this->read_virtual(value, bytes))
                {
                    continue;
                }
            }

            // Text is shown as text: wide where every other byte is zero, narrow otherwise.
            const auto printable = [](const uint8_t byte) { return byte >= 0x20 && byte < 0x7F; };
            const auto wide =
                printable(bytes[0]) && bytes[1] == 0 && printable(bytes[2]) && bytes[3] == 0 && printable(bytes[4]) && bytes[5] == 0;
            const auto narrow = std::ranges::all_of(std::span{bytes}.first(4), printable);
            values += " [" + name + "]=";
            if (wide || narrow)
            {
                constexpr size_t longest = 160;
                std::string text{};
                for (uint64_t at = value; text.size() < longest; at += wide ? 2 : 1)
                {
                    std::array<uint8_t, 1> character{};
                    if (!this->read_virtual(at, character) || !printable(character[0]))
                    {
                        break;
                    }
                    text.push_back(static_cast<char>(character[0]));
                }
                values += (wide ? "L\"" : "\"") + text + "\"";
                continue;
            }
            for (const auto byte : bytes)
            {
                constexpr std::string_view digits{"0123456789abcdef"};
                values += digits[byte >> 4];
                values += digits[byte & 15];
            }
        }
        return values;
    }

    std::string uefi_emulator::impl::describe_stack()
    {
        constexpr uint64_t slots = 0x200;
        constexpr size_t most = 12;
        const auto follows_a_call = [this](const uint64_t address) {
            std::array<uint8_t, 7> before{};
            if (!this->read_virtual(address - before.size(), before))
            {
                return false;
            }
            // call rel32, and call through a register or memory with 2, 3, 6 or 7 bytes
            const auto indirect = [&](const size_t at) { return before[at] == 0xFF && (before[at + 1] & 0x38) == 0x10; };
            return before[2] == 0xE8 || indirect(5) || indirect(4) || indirect(1) || indirect(0);
        };

        std::string text{};
        size_t found{};
        const auto stack = this->emu.read_stack_pointer();
        for (uint64_t slot = 0; slot < slots && found < most; ++slot)
        {
            uint64_t value{};
            if (!this->try_read_virtual(stack + slot * 8, value))
            {
                break;
            }
            if (value < uefi::page_size || !follows_a_call(value))
            {
                continue;
            }

            const auto place = this->describe_address(value);
            if (place.starts_with("0x") || place.starts_with("the firmware's"))
            {
                continue;
            }
            text += (found == 0 ? "" : ", ") + place;
            ++found;
        }
        return text;
    }

    uefi::status uefi_emulator::impl::load_image(const std::span<const std::byte> data, std::string name, const uint64_t parent,
                                                 const uint64_t device, const uint64_t file_path, uint64_t& handle)
    {
        const auto subsystem = subsystem_of(data);
        if (!subsystem)
        {
            return uefi::load_error;
        }

        const auto headers = value_at<uint32_t>(data, 0x3C);
        const auto optional = uint64_t{headers} + 24;
        if (value_at<uint16_t>(data, headers + 4) != machine_x64 || !is_efi_subsystem(*subsystem))
        {
            return uefi::unsupported;
        }

        const auto section_count = value_at<uint16_t>(data, headers + 6);
        const auto optional_size = value_at<uint16_t>(data, headers + 20);
        const auto entry_point = value_at<uint32_t>(data, optional + 16);
        const auto preferred_base = value_at<uint64_t>(data, optional + 24);
        const auto image_size = value_at<uint32_t>(data, optional + 56);
        const auto header_size = value_at<uint32_t>(data, optional + 60);
        const auto directory_count = value_at<uint32_t>(data, optional + 108);
        if (image_size == 0 || header_size > data.size() || header_size > image_size)
        {
            return uefi::load_error;
        }

        auto type = uefi::loader_code;
        if (*subsystem == subsystem_efi_runtime_driver)
        {
            type = uefi::runtime_services_code;
        }
        else if (*subsystem == subsystem_efi_boot_service_driver)
        {
            type = uefi::boot_services_code;
        }
        const auto base = this->allocate_pages(type, pages_of(image_size));
        if (base == 0)
        {
            return uefi::out_of_resources;
        }

        auto loaded = std::make_unique<image>();
        loaded->name = std::move(name);
        loaded->base = base;
        loaded->size = pages_of(image_size) * uefi::page_size;
        loaded->entry_point = base + entry_point;
        loaded->subsystem = *subsystem;

        this->emu.write_memory(base, data.data(), header_size);
        for (uint16_t i = 0; i < section_count; ++i)
        {
            const auto section = optional + optional_size + uint64_t{i} * 40;
            std::array<char, 9> section_name{};
            for (size_t k = 0; k < 8; ++k)
            {
                section_name[k] = value_at<char>(data, section + k);
            }

            const auto virtual_size = value_at<uint32_t>(data, section + 8);
            const auto virtual_address = value_at<uint32_t>(data, section + 12);
            const auto raw_size = value_at<uint32_t>(data, section + 16);
            const auto raw_offset = value_at<uint32_t>(data, section + 20);
            const auto characteristics = value_at<uint32_t>(data, section + 36);
            const auto copied = std::min(raw_size, virtual_size == 0 ? raw_size : virtual_size);
            if (uint64_t{virtual_address} + std::max(virtual_size, copied) > image_size || uint64_t{raw_offset} + copied > data.size())
            {
                this->free_pages(base, pages_of(image_size));
                return uefi::load_error;
            }

            if (copied != 0)
            {
                this->emu.write_memory(base + virtual_address, data.data() + raw_offset, copied);
            }
            loaded->sections.push_back(image_section{.name = section_name.data(),
                                                     .rva = virtual_address,
                                                     .size = std::max(virtual_size, raw_size),
                                                     .executable = (characteristics & section_executable) != 0});
        }

        constexpr uint32_t relocation_directory = 5;
        const auto delta = base - preferred_base;
        if (delta != 0 && directory_count > relocation_directory)
        {
            const auto directory = optional + 112 + uint64_t{relocation_directory} * 8;
            const auto relocations = value_at<uint32_t>(data, directory);
            const auto relocations_size = value_at<uint32_t>(data, directory + 4);
            for (uint64_t offset = 0; offset + 8 <= relocations_size;)
            {
                const auto block = base + relocations + offset;
                const auto page = this->read<uint32_t>(block);
                const auto block_size = this->read<uint32_t>(block + 4);
                if (block_size < 8 || offset + block_size > relocations_size)
                {
                    break;
                }

                for (uint64_t entry = 8; entry + 2 <= block_size; entry += 2)
                {
                    const auto value = this->read<uint16_t>(block + entry);
                    const auto target = base + page + (value & 0xFFF);
                    constexpr uint16_t relocation_highlow = 3;
                    constexpr uint16_t relocation_dir64 = 10;
                    if (value >> 12 == relocation_dir64)
                    {
                        this->write<uint64_t>(target, this->read<uint64_t>(target) + delta);
                    }
                    else if (value >> 12 == relocation_highlow)
                    {
                        this->write<uint32_t>(target, this->read<uint32_t>(target) + static_cast<uint32_t>(delta));
                    }
                }
                offset += block_size;
            }
        }

        const auto protocol = this->allocate_firmware(uefi::loaded_image::size);
        this->write<uint32_t>(protocol + uefi::loaded_image::revision, uefi::loaded_image::revision_value);
        this->write<uint64_t>(protocol + uefi::loaded_image::parent_handle, parent);
        this->write<uint64_t>(protocol + uefi::loaded_image::system_table, this->system_table);
        this->write<uint64_t>(protocol + uefi::loaded_image::device_handle, device);
        this->write<uint64_t>(protocol + uefi::loaded_image::file_path, file_path);
        this->write<uint64_t>(protocol + uefi::loaded_image::image_base, base);
        this->write<uint64_t>(protocol + uefi::loaded_image::image_size, image_size);
        this->write<uint32_t>(protocol + uefi::loaded_image::image_code_type, static_cast<uint32_t>(type));
        // The data type of each kind of image is the one after its code type.
        this->write<uint32_t>(protocol + uefi::loaded_image::image_data_type, static_cast<uint32_t>(type) + 1);
        loaded->loaded_image = protocol;

        handle = 0;
        this->install_protocol(handle, uefi::guids::loaded_image, protocol);
        if (file_path != 0)
        {
            this->install_protocol(handle, uefi::guids::loaded_image_device_path, file_path);
        }
        loaded->handle = handle;

        // An image that another image writes into is being patched, which is how a boot program takes hold of the
        // next one.
        auto* target = loaded.get();
        this->emu.hook_memory_write(
            base, static_cast<size_t>(loaded->size),
            [this, target](cpu_interface&, const uint64_t address, const void*, const size_t size) {
                // Once the boot services are left the memory of a boot program is the system's to use again.
                constexpr uint16_t runtime_driver = 12;
                if (this->exited_boot_services && target->subsystem != runtime_driver)
                {
                    return;
                }

                const auto writer = this->emu.read_instruction_pointer();
                if (this->find_image_by_address(writer) == target)
                {
                    return;
                }

                const auto rva = address - target->base;
                const auto section =
                    std::ranges::find_if(target->sections, [&](const image_section& s) { return rva >= s.rva && rva - s.rva < s.size; });
                // Bytes written one after the other by the same image are one patch.
                const auto image_of = [](const std::string& location) { return location.substr(0, location.find('+')); };
                auto actor = this->describe_address(writer);
                if (!this->observations.empty())
                {
                    auto& last = this->observations.back();
                    if (last.what == uefi_observation::kind::image_patched && image_of(last.actor) == image_of(actor) &&
                        last.address + last.size == address)
                    {
                        last.size += size;
                        return;
                    }
                }

                this->observe(uefi_observation{
                    .what = uefi_observation::kind::image_patched,
                    .actor = std::move(actor),
                    .target = target->name + "+" + hex(rva) + (section == target->sections.end() ? "" : " (" + section->name + ")"),
                    .address = address,
                    .size = size,
                });
            });

        this->log.info("Loaded %s at 0x%" PRIx64 " (entry point 0x%" PRIx64 ")\n", loaded->name.c_str(), loaded->base, loaded->entry_point);
        this->watch_places_in(loaded->name, loaded->base);
        this->images.push_back(std::move(loaded));
        return uefi::success;
    }

    void uefi_emulator::impl::start_image(image& target, const uint64_t /*parent*/, std::function<void(uefi::status)> done)
    {
        target.started = true;
        const std::array<uint64_t, 2> arguments{target.handle, this->system_table};
        this->call_guest(
            target.entry_point, arguments,
            [this, handle = target.handle, done = std::move(done)](const uint64_t result) {
                if (auto* finished = this->find_image(handle))
                {
                    finished->exit_status = result;
                }
                done(result);
            },
            target.handle);
    }

    // --[ What the program does to the firmware ]---------------------------------------------------------------------

    void uefi_emulator::impl::observe(uefi_observation observation)
    {
        this->log.print(color::yellow, "UEFI: %s\n", observation.describe().c_str());
        this->observations.push_back(std::move(observation));
    }

    void uefi_emulator::impl::watch_field(const uint64_t address, std::string name)
    {
        this->watched_slots[address] = std::move(name);
    }

    void uefi_emulator::impl::watch_pointers(const uint64_t address, const uint64_t size, const std::string_view table_name,
                                             const uint64_t first_slot, const std::span<const std::string_view> names)
    {
        for (size_t i = 0; i < names.size(); ++i)
        {
            this->watch_field(address + first_slot + i * 8, std::string{table_name} + "." + std::string{names[i]});
        }

        this->emu.hook_memory_write(
            address, static_cast<size_t>(size),
            [this](cpu_interface&, const uint64_t written, const void* data, const size_t written_size) {
                const auto slot = this->watched_slots.find(written & ~uint64_t{7});
                if (slot == this->watched_slots.end())
                {
                    return;
                }
                // With the boot services their table and the protocols are gone, and the memory is the system's to
                // use. The system table and the runtime services stay.
                if (this->exited_boot_services && !slot->second.starts_with("SystemTable.") &&
                    !slot->second.starts_with("RuntimeServices."))
                {
                    return;
                }

                uint64_t value{};
                if (written == slot->first && written_size == sizeof(value) && data)
                {
                    std::memcpy(&value, data, sizeof(value));
                }
                if (value == this->read<uint64_t>(slot->first))
                {
                    return;
                }

                const auto service = !slot->second.starts_with("SystemTable.");
                this->observe(uefi_observation{
                    .what = service ? uefi_observation::kind::service_replaced : uefi_observation::kind::table_changed,
                    .actor = this->describe_address(this->emu.read_instruction_pointer()),
                    .target = slot->second,
                    .address = slot->first,
                    .size = written_size,
                    .value = value,
                    .value_location = this->describe_address(value),
                });
            });
    }

    // --[ The run ]---------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::fail(std::string reason)
    {
        if (!this->should_stop)
        {
            this->stop_reason = std::move(reason);
            this->log.error("UEFI: %s\n", this->stop_reason.c_str());
        }
        this->should_stop = true;
        this->emu.stop();
    }

    // The end of a run by a fault of the program: where the processor stood goes into the log with it.
    void uefi_emulator::impl::fail_with_state(std::string reason)
    {
        const auto already_stopping = this->should_stop;
        this->fail(std::move(reason));
        if (!already_stopping)
        {
            this->log.info("UEFI: the registers:%s\n", this->describe_registers().c_str());
            this->log.info("UEFI: it was called from: %s\n", this->describe_stack().c_str());
        }
    }

    void uefi_emulator::impl::setup_hooks()
    {
        this->emu.hook_instruction(x86_hookable_instructions::syscall, [this](cpu_interface&, uint64_t) { return this->dispatch(); });

        const auto read_counter = [this](const bool with_processor) {
            const auto ticks = this->timestamp_counter();
            this->emu.reg(x86_register::rax, uint64_t{static_cast<uint32_t>(ticks)});
            this->emu.reg(x86_register::rdx, ticks >> 32);
            if (with_processor)
            {
                this->emu.reg(x86_register::rcx, uint64_t{0});
            }
            return instruction_hook_continuation::skip_instruction;
        };
        this->emu.hook_instruction(x86_hookable_instructions::rdtsc,
                                   [read_counter](cpu_interface&, uint64_t) { return read_counter(false); });
        this->emu.hook_instruction(x86_hookable_instructions::rdtscp,
                                   [read_counter](cpu_interface&, uint64_t) { return read_counter(true); });

        const auto take_exception = [this](const int raw_interrupt) {
            // An exception goes to the handler the program has for it. One it has none for ends the run.
            if (this->deliver_exception(raw_interrupt))
            {
                return;
            }

            const auto interrupt = raw_interrupt & interrupt_vector_mask;
            constexpr int page_fault = 14;
            auto what = "Exception " + std::to_string(interrupt) + " at " + this->describe_address(this->emu.read_instruction_pointer());
            if (interrupt == page_fault)
            {
                const auto address = this->emu.reg<uint64_t>(x86_register::cr2);
                what += ": no page is mapped at " + hex(address) +
                        " (the entries of the page tables on the way to it: " + this->describe_translation(address) + ")";
            }
            this->fail_with_state(std::move(what));
        };
        this->emu.hook_interrupt([take_exception](cpu_interface&, const int raw_interrupt) { take_exception(raw_interrupt); });
        // An instruction the processor does not have is its exception 6, which the backend tells of by itself.
        this->emu.hook_instruction(x86_hookable_instructions::invalid, [take_exception](cpu_interface&, uint64_t) {
            constexpr int invalid_opcode = 6;
            take_exception(invalid_opcode);
            return instruction_hook_continuation::skip_instruction;
        });

        this->emu.hook_memory_violation([this](cpu_interface&, const uint64_t address, const size_t size, const memory_operation operation,
                                               const memory_violation_type type) {
            std::string_view what{"execute"};
            if (operation == memory_permission::read || operation == memory_permission::write)
            {
                what = operation == memory_permission::read ? "read" : "write";
            }
            this->fail_with_state(this->describe_address(this->emu.read_instruction_pointer()) + " tried to " + std::string{what} + " " +
                                  std::to_string(size) + " byte(s) at " + hex(address) + ", which is " +
                                  (type == memory_violation_type::unmapped ? "no memory of the machine" : "protected"));
            return memory_violation_continuation::stop;
        });

        for (const auto watched : this->settings.watched_addresses)
        {
            this->watch(watched);
        }
    }

    void uefi_emulator::impl::watch(const uint64_t address)
    {
        this->emu.hook_memory_execution(address, [this](cpu_interface&, const uint64_t place) {
            const auto holds = [this](const uefi_settings::watch_condition& condition) {
                auto value = this->emu.reg<uint64_t>(condition.base);
                if (condition.offset)
                {
                    std::array<uint8_t, 8> raw{};
                    if (!this->read_virtual(value + static_cast<uint64_t>(*condition.offset), raw))
                    {
                        return false;
                    }
                    std::memcpy(&value, raw.data(), sizeof(value));
                }
                return (value == condition.value) != condition.differs;
            };
            if (this->executed < this->settings.watch_after || !std::ranges::all_of(this->settings.watch_if, holds))
            {
                return;
            }
            this->watch_hits.push_back(place);
            const auto values = this->describe_registers();
            this->log.info("UEFI: at %s:%s\n", this->describe_address(place).c_str(), values.c_str());
            this->log.info("UEFI: it was called from: %s\n", this->describe_stack().c_str());

            if (this->settings.stop_at_watch)
            {
                this->fail("The processor came to " + this->describe_address(place) + ", a watched place the run was to end at");
            }
        });
    }

    void uefi_emulator::impl::watch_places_in(const std::string_view image, const uint64_t base)
    {
        const auto same_name = [image](const std::string_view name) {
            return std::ranges::equal(name, image, [](const char a, const char b) {
                return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
            });
        };
        for (const auto& [name, offset] : this->settings.watched_places)
        {
            if (same_name(name))
            {
                this->watch(base + offset);
            }
        }
    }

    // UEFI hands a boot program a processor with paging on and every address of the machine's memory mapped to
    // itself. A loader reads these tables, makes its own, and switches between the two.
    void uefi_emulator::impl::build_page_tables()
    {
        constexpr uint64_t entries = 512;
        constexpr uint64_t present_and_writable = 0x3;
        constexpr uint64_t large_page = 0x80;
        constexpr uint64_t large_page_size = 0x200000;
        constexpr uint64_t gigabytes = 4;
        constexpr uint32_t msr_efer = 0xC0000080;

        // One table of the top level, one below it, and one of 2 MiB pages for each of the first four gigabytes.
        const auto tables = this->allocate_pages(uefi::boot_services_data, 2 + gigabytes);
        const auto directory_pointers = tables + uefi::page_size;
        this->write<uint64_t>(tables, directory_pointers | present_and_writable);
        for (uint64_t gigabyte = 0; gigabyte < gigabytes; ++gigabyte)
        {
            const auto directory = tables + (2 + gigabyte) * uefi::page_size;
            this->write<uint64_t>(directory_pointers + gigabyte * 8, directory | present_and_writable);
            for (uint64_t entry = 0; entry < entries; ++entry)
            {
                this->write<uint64_t>(directory + entry * 8,
                                      (gigabyte * entries + entry) * large_page_size | present_and_writable | large_page);
            }
        }

        // CR4: DE, PAE, MCE, OSFXSR, OSXMMEXCPT. EFER: LME, LMA, NXE - the system calls are a system's to turn on.
        // CR0: PE, MP, ET, NE, WP, PG.
        this->emu.reg<uint64_t>(x86_register::cr3, tables);
        this->emu.reg<uint64_t>(x86_register::cr4, 0x668);
        this->emu.write_system_register(msr_efer, 0xD00);
        this->emu.reg<uint64_t>(x86_register::cr0, 0x80010033);

        // As the firmware of a machine with virtualization switched on in its setup leaves it: VMX allowed, and that
        // locked. A processor without VMX has no such register and takes no notice.
        this->emu.write_system_register(uefi::msr::feature_control, uefi::msr::feature_control_locked | uefi::msr::vmx_allowed);

        // And the memory type range registers, which are on: memory is write-back; the 640 KiB at the bottom have
        // fixed ranges that say so again, and those from there to 1 MiB stay at not cached; and one variable range
        // takes what lies between the end of the memory and 4 GiB, where the devices of a PC answer, out of the
        // caches.
        const auto hole = four_gigabytes - this->device_memory_base;
        constexpr auto addresses = (uint64_t{1} << uefi::physical_address_bits) - 1;
        this->emu.write_system_register(uefi::msr::fixed_ranges_64k, uefi::msr::every_range_write_back);
        this->emu.write_system_register(uefi::msr::fixed_ranges_16k, uefi::msr::every_range_write_back);
        this->emu.write_system_register(uefi::msr::variable_range_base, this->device_memory_base | uefi::msr::uncacheable);
        this->emu.write_system_register(uefi::msr::variable_range_mask, (~(hole - 1) & addresses) | uefi::msr::range_valid);
        this->emu.write_system_register(uefi::msr::default_memory_type,
                                        uefi::msr::ranges_enabled | uefi::msr::fixed_ranges_enabled | uefi::msr::write_back);
    }

    void uefi_emulator::impl::run()
    {
        while (!this->should_stop)
        {
            // The processor runs up to the next event of a device, and while a device counts time the time it runs
            // is the machine's.
            const auto awake = this->devices_are_awake();
            const auto slice = this->next_slice();
            try
            {
                this->emu.start(slice);
                this->executed += slice;
                if (awake)
                {
                    this->run_time += slice;
                }
            }
            catch (const std::exception& e)
            {
                this->fail(e.what());
            }

            if (!this->should_stop)
            {
                this->wait_if_halted();
            }
            if (!this->should_stop)
            {
                this->service_devices();
            }
            if (!this->should_stop)
            {
                this->start_due_inputs();
                if (this->callbacks.on_poll)
                {
                    this->callbacks.on_poll();
                }
            }

            if (!this->should_stop && this->settings.sample_interval != 0 && this->executed >= this->next_sample)
            {
                // Where a program is that has gone quiet: the place, the ring, and the return addresses on its stack.
                this->next_sample = this->executed + this->settings.sample_interval;
                this->samples.push_back(this->executed);
                constexpr uint64_t ring_bits = 3;
                this->log.info("UEFI: after %" PRIu64 " instructions the processor is at %s in ring %d%s, called from: %s\n",
                               this->executed, this->describe_address(this->emu.read_instruction_pointer()).c_str(),
                               static_cast<int>(this->emu.reg<uint64_t>(x86_register::cs) & ring_bits),
                               this->emu.in_guest_mode() ? ", as the guest of the program's hypervisor" : "",
                               this->describe_stack().c_str());
            }

            if (!this->should_stop && !this->power_button_pressed && this->settings.power_button_at != 0 &&
                this->executed >= this->settings.power_button_at)
            {
                this->power_button_pressed = true;
                this->power.status |= uefi::power::power_button_event;
                this->settle_power_events(this->machine_time());
                this->update_interrupt_line();
                this->log.info("UEFI: the power button is pressed, after %" PRIu64 " instructions\n", this->executed);
            }

            if (!this->should_stop && this->settings.progress_interval != 0 && this->executed >= this->next_progress)
            {
                this->next_progress = this->executed + this->settings.progress_interval;
                if (this->callbacks.on_progress)
                {
                    this->callbacks.on_progress(this->executed);
                }
            }

            if (!this->should_stop && this->settings.instruction_limit != 0 && this->executed >= this->settings.instruction_limit)
            {
                this->fail_with_state("The program ran for the " + std::to_string(this->settings.instruction_limit) +
                                      " instructions it was given");
            }
        }
    }

    uefi_emulator::impl::impl(uefi_emulator& owner, uefi_settings settings, uefi_callbacks callbacks)
        : owner(owner),
          emu(*owner.emu_),
          memory(*owner.emu_, memory_layout{.allocation_granularity = uefi::page_size,
                                            .min_mmap_address = 0,
                                            .max_mmap_end = 0x0000800000000000ULL,
                                            .default_mmap_base = 0x0000700000000000ULL}),
          log(owner.log),
          settings(std::move(settings)),
          callbacks(std::move(callbacks))
    {
        constexpr uint64_t least_memory = 0x4000000;
        constexpr uint64_t most_memory = 0xC0000000;
        this->ram_top = std::clamp<uint64_t>(this->settings.memory_size & ~(uefi::page_size - 1), least_memory, most_memory);
        this->next_sample = this->settings.sample_interval;
        this->next_progress = this->settings.progress_interval;
        uefi::check_inputs(this->settings.input);
        std::ranges::stable_sort(this->settings.input, {}, &uefi_input::at);
        if (this->settings.clock_start)
        {
            this->started = std::chrono::system_clock::time_point{std::chrono::seconds{*this->settings.clock_start}};
        }
        if (!this->memory.allocate_memory(0, static_cast<size_t>(low_memory_top), memory_permission::all) ||
            !this->memory.allocate_memory(high_memory_base, static_cast<size_t>(this->ram_top - high_memory_base), memory_permission::all))
        {
            throw std::runtime_error("The machine's memory cannot be made");
        }
        // The first page is the firmware's for good, so that no allocation is at address 0.
        this->regions[0] = region{.pages = 1, .type = uefi::boot_services_data, .fixed = true};
        this->regions[low_memory_top] =
            region{.pages = (high_memory_base - low_memory_top) / uefi::page_size, .type = uefi::reserved_memory, .fixed = true};
        // What lies behind the memory, from a power of two below 4 GiB on, is for the registers of devices.
        auto hole = four_gigabytes / 2;
        while (four_gigabytes - hole < this->ram_top && hole > uefi::page_size)
        {
            hole /= 2;
        }
        this->device_memory_base = four_gigabytes - hole;
        this->frame_buffer = this->device_memory_base;
        this->pci_memory_base = this->frame_buffer + uefi::graphics::frame_buffer_size;
        if (!this->memory.allocate_memory(this->frame_buffer, static_cast<size_t>(uefi::graphics::frame_buffer_size),
                                          memory_permission::read_write))
        {
            throw std::runtime_error("The display's memory cannot be made");
        }
        this->setup_hooks();
        this->build_devices();

        this->stub_capacity = stub_pages * uefi::page_size / stub_size;
        this->stub_base = this->allocate_pages(uefi::boot_services_code, stub_pages);
        // A stub is the trap the firmware answers and the return to the caller.
        constexpr std::array<uint8_t, stub_size> stub{0x0F, 0x05, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
                                                      0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC};
        for (uint64_t i = 0; i < this->stub_capacity; ++i)
        {
            this->emu.write_memory(this->stub_base + i * stub_size, stub.data(), stub.size());
        }
        this->return_stub = this->add_service("return to the firmware", {});

        // The processor is in long mode, in ring 0, with flat segments.
        constexpr uint16_t data_selector = 0x30;
        constexpr uint16_t code_selector = 0x38;
        const auto gdt = this->allocate_pages(uefi::boot_services_data, 1);
        const auto descriptor = [&](const uint16_t selector, const uint8_t access, const uint8_t granularity) {
            const std::array<uint8_t, 8> entry{0xFF, 0xFF, 0, 0, 0, access, granularity, 0};
            this->emu.write_memory(gdt + selector, entry.data(), entry.size());
        };
        descriptor(data_selector, 0x93, 0xCF);
        descriptor(code_selector, 0x9B, 0xAF);
        this->emu.load_gdt(gdt, 0x3F);

        // The table of interrupt handlers has all its 256 entries, and none of them leads anywhere: what the firmware
        // does about an interrupt is the emulator's to do. A program that writes an entry handles that interrupt itself.
        constexpr uint64_t idt_size = 256 * 16;
        const auto idt = this->allocate_pages(uefi::boot_services_data, 1);
        this->emu.load_idt(idt, static_cast<uint32_t>(idt_size - 1));
        this->build_page_tables();
        this->emu.hook_memory_write(idt, idt_size, [this, idt](cpu_interface&, const uint64_t address, const void*, const size_t size) {
            // The table is the firmware's for as long as the processor uses it. A program that has loaded its own
            // leaves this one behind as memory.
            x86_64_emulator::descriptor_table_register current{};
            if (!this->emu.read_descriptor_table(static_cast<int>(x86_register::idtr), current) ||
                this->translate(current.base).value_or(current.base) != idt)
            {
                return;
            }

            const auto vector = (address - idt) / 16;
            if (!this->observations.empty() && this->observations.back().what == uefi_observation::kind::interrupt_vector_set &&
                this->observations.back().address == idt + vector * 16)
            {
                return;
            }

            this->observe(uefi_observation{
                .what = uefi_observation::kind::interrupt_vector_set,
                .actor = this->describe_address(this->emu.read_instruction_pointer()),
                .target = "interrupt vector " + std::to_string(vector),
                .address = idt + vector * 16,
                .size = size,
            });
        });
        this->emu.reg<uint16_t>(x86_register::cs, code_selector);
        for (const auto segment : {x86_register::ss, x86_register::ds, x86_register::es, x86_register::fs, x86_register::gs})
        {
            this->emu.reg<uint16_t>(segment, data_selector);
        }

        this->build_tables();
        this->build_platform_tables();
        this->build_boot_device();
        this->seed_variables();

        const auto stack = this->allocate_pages(uefi::boot_services_data, stack_pages);
        this->emu.reg(x86_register::rsp, stack + stack_pages * uefi::page_size - 0x100);

        if (is_windows_boot_application(this->settings.image))
        {
            throw std::runtime_error(this->settings.image.string() +
                                     " is a Windows boot application: the Windows Boot Manager starts it, with parameters of its "
                                     "own, and the firmware cannot");
        }

        const auto data = read_file(this->settings.image);
        uint64_t handle{};
        std::error_code error{};
        auto relative = std::filesystem::relative(this->settings.image, this->partition, error);
        if (error || relative.empty() || relative.native().starts_with(std::filesystem::path{".."}.native()))
        {
            relative = this->settings.image.filename();
        }

        std::u16string guest_path{u"\\"};
        guest_path += relative.generic_u16string();
        std::ranges::replace(guest_path, u'/', u'\\');

        // The path of the image on its device: a file path node and the end of the path.
        const auto node_size = 4 + (guest_path.size() + 1) * sizeof(char16_t);
        const auto file_path = this->allocate_firmware(node_size + 4);
        this->write<uint8_t>(file_path, uefi::device_path::type_media);
        this->write<uint8_t>(file_path + 1, uefi::device_path::subtype_file_path);
        this->write<uint16_t>(file_path + 2, static_cast<uint16_t>(node_size));
        this->emu.write_memory(file_path + 4, guest_path.data(), guest_path.size() * sizeof(char16_t));
        this->write<uint8_t>(file_path + node_size, uefi::device_path::type_end);
        this->write<uint8_t>(file_path + node_size + 1, uefi::device_path::subtype_end_entire);
        this->write<uint16_t>(file_path + node_size + 2, 4);

        const auto status = this->load_image(data, this->settings.image.filename().string(), 0, this->boot_device, file_path, handle);
        if (status != uefi::success)
        {
            throw std::runtime_error(this->settings.image.string() + " is not an EFI image for x64 (status " + hex(status) + ")");
        }

        auto& main_image = *this->find_image(handle);
        if (!this->settings.load_options.empty())
        {
            const auto options = this->write_string(this->settings.load_options);
            this->write<uint32_t>(main_image.loaded_image + uefi::loaded_image::load_options_size,
                                  static_cast<uint32_t>((this->settings.load_options.size() + 1) * sizeof(char16_t)));
            this->write<uint64_t>(main_image.loaded_image + uefi::loaded_image::load_options, options);
        }

        this->start_image(main_image, 0, [this](const uefi::status result) {
            this->exit_status = result;
            this->should_stop = true;
            this->emu.stop();
        });
    }

    uefi_emulator::uefi_emulator(std::unique_ptr<x86_64_emulator> emu, uefi_settings settings, uefi_callbacks callbacks)
        : emu_(std::move(emu))
    {
        this->impl_ = std::make_unique<impl>(*this, std::move(settings), std::move(callbacks));
    }

    uefi_emulator::~uefi_emulator() = default;

    void uefi_emulator::start()
    {
        this->impl_->run();
    }

    void uefi_emulator::stop()
    {
        this->impl_->should_stop = true;
        this->emu_->stop();
    }

    std::optional<uefi::status> uefi_emulator::exit_status() const
    {
        return this->impl_->exit_status;
    }

    const std::string& uefi_emulator::stop_reason() const
    {
        return this->impl_->stop_reason;
    }

    bool uefi_emulator::boot_services_exited() const
    {
        return this->impl_->exited_boot_services;
    }

    const std::vector<uefi_observation>& uefi_emulator::observations() const
    {
        return this->impl_->observations;
    }

    std::vector<uefi_image_info> uefi_emulator::images() const
    {
        std::vector<uefi_image_info> result{};
        for (const auto& entry : this->impl_->images)
        {
            result.push_back(uefi_image_info{.name = entry->name,
                                             .handle = entry->handle,
                                             .base = entry->base,
                                             .size = entry->size,
                                             .entry_point = entry->entry_point,
                                             .subsystem = entry->subsystem,
                                             .started = entry->started,
                                             .exit_status = entry->exit_status});
        }
        for (const auto& [base, image] : this->impl_->mapped_images)
        {
            result.push_back(uefi_image_info{.name = image.second, .base = base, .size = image.first, .started = true, .mapped = true});
        }
        return result;
    }

    const std::vector<std::string>& uefi_emulator::calls() const
    {
        return this->impl_->calls;
    }

    std::vector<std::string> uefi_emulator::disk_owners(const uint64_t sector, const uint64_t count) const
    {
        std::vector<std::string> owners{};
        if (this->impl_->disk)
        {
            for (const auto owner : this->impl_->disk->owners_of(sector, count))
            {
                owners.emplace_back(owner);
            }
        }
        return owners;
    }

    const std::vector<uint64_t>& uefi_emulator::watch_hits() const
    {
        return this->impl_->watch_hits;
    }

    const std::vector<uint64_t>& uefi_emulator::samples() const
    {
        return this->impl_->samples;
    }

    uefi_screen uefi_emulator::screen() const
    {
        return this->impl_->screen();
    }

    uint64_t uefi_emulator::memory_size() const
    {
        return this->impl_->ram_top;
    }

    bool uefi_emulator::read_memory(const uint64_t address, const std::span<std::byte> data) const
    {
        const auto top = this->impl_->ram_top;
        return address <= top && data.size() <= top - address && this->emu_->try_read_memory(address, data.data(), data.size());
    }

    uint64_t uefi_emulator::disk_sectors() const
    {
        return this->impl_->disk ? this->impl_->disk->sectors() : 0;
    }

    bool uefi_emulator::read_disk(const uint64_t sector, const std::span<std::byte> data) const
    {
        return this->impl_->disk && this->impl_->disk->read(sector, data);
    }

    x86_64_emulator& uefi_emulator::emu()
    {
        return *this->emu_;
    }
}
