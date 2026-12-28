#include "uefi_internal.hpp"
#include "state/uefi_fingerprint.hpp"
#include "devices/uefi_tpm_device.hpp"

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <fstream>
#include <iterator>
#include <ranges>

#include <utils/finally.hpp>

namespace sogen
{
    namespace
    {
        // A program that hooks a service in its code moves the first instructions elsewhere and comes back behind them.
        // They are two that do nothing, so that the trap, which the firmware knows by the memory it is in, stays where
        // it is.
        constexpr uint64_t stub_size = 32;
        constexpr uint64_t trap_offset = 16;
        constexpr uint64_t trap_size = 2;
        constexpr uint64_t stub_pages = 8;
        constexpr uint64_t stack_pages = 0x80;
        constexpr uint64_t pool_chunk_pages = 0x40;

        constexpr uint16_t machine_x64 = 0x8664;
        constexpr uint32_t image_signature = 0x00004550;
        constexpr uint16_t optional_magic_64 = 0x20B;
        constexpr uint16_t subsystem_efi_application = 10;
        constexpr uint16_t subsystem_efi_boot_service_driver = 11;
        constexpr uint16_t subsystem_efi_runtime_driver = 12;
        constexpr uint16_t subsystem_windows_boot_application = 16;

        constexpr uint32_t section_executable = 0x20000000;

        // The privilege level the processor runs at, in the selector of its code segment.
        constexpr uint64_t ring_bits = 3;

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

        // What an image is that says it is more than it has.
        template <typename T>
        T value_at(const std::span<const std::byte> data, const uint64_t offset)
        {
            T value{};

            if (!read_at(data, offset, value))
            {
                throw uefi::damaged_image("The image is cut short");
            }

            return value;
        }

        std::optional<uint16_t> subsystem_of(const std::span<const std::byte> data)
        {
            uint32_t header{};
            uint32_t signature{};
            uint16_t magic{};
            uint16_t subsystem{};

            if (!read_at(data, 0x3C, header) || !read_at(data, header, signature) || signature != image_signature
                || !read_at(data, uint64_t{header} + 24, magic) || magic != optional_magic_64
                || !read_at(data, uint64_t{header} + 24 + 68, subsystem))
            {
                return std::nullopt;
            }

            return subsystem;
        }

        bool is_efi_subsystem(const uint16_t subsystem)
        {
            return subsystem >= subsystem_efi_application && subsystem <= subsystem_efi_runtime_driver;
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

                if (code >= 0xD800 && code < 0xDC00 && i + 1 < text.size() && text[i + 1] >= 0xDC00
                    && text[i + 1] < 0xE000)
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

            snprintf(
                buffer.data(),
                buffer.size(),
                "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                id.data1,
                id.data2,
                id.data3,
                id.data4[0],
                id.data4[1],
                id.data4[2],
                id.data4[3],
                id.data4[4],
                id.data4[5],
                id.data4[6],
                id.data4[7]
            );

            return buffer.data();
        }

        std::string name_of(const guid& id)
        {
            const auto known = known_name(id);
            return known.empty() ? format_guid(id) : std::string{known};
        }

        time to_time(const std::chrono::sys_seconds point)
        {
            const auto day = std::chrono::floor<std::chrono::days>(point);
            const std::chrono::year_month_day date{day};
            const std::chrono::hh_mm_ss clock{point - day};

            time result{};
            result.year = static_cast<uint16_t>(static_cast<int>(date.year()));
            result.month = static_cast<uint8_t>(static_cast<unsigned>(date.month()));
            result.day = static_cast<uint8_t>(static_cast<unsigned>(date.day()));
            result.hour = static_cast<uint8_t>(clock.hours().count());
            result.minute = static_cast<uint8_t>(clock.minutes().count());
            result.second = static_cast<uint8_t>(clock.seconds().count());

            return result;
        }

        time to_time(const std::chrono::system_clock::time_point point)
        {
            const auto second = std::chrono::floor<std::chrono::seconds>(point);
            auto result = to_time(second);

            result.nanosecond = static_cast<uint32_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(point - second).count()
            );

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

    std::vector<std::byte> uefi::read_file(const std::filesystem::path& file)
    {
        std::ifstream stream(uefi::openable(file), std::ios::binary);

        if (!stream)
        {
            throw std::runtime_error("Cannot open " + utf8_path_string(file));
        }

        const std::vector<char> bytes{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
        std::vector<std::byte> data(bytes.size());

        std::memcpy(data.data(), bytes.data(), bytes.size());

        return data;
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
            return this->actor + " wrote " + std::to_string(this->size) + " byte" + (this->size == 1 ? "" : "s")
                + " into " + this->target;

        case kind::table_changed:
            return this->actor + " changed " + this->target + " to " + hex(this->value);

        case kind::runtime_memory_allocated:
            return this->actor + " allocated " + hex(this->size) + " bytes of " + this->target + " at "
                + hex(this->address) + ", which outlive the boot services";

        case kind::variable_written:
            return this->actor + (this->size == 0 ? " deleted the variable " : " wrote the variable ") + this->target
                + (this->size == 0 ? "" : " (" + std::to_string(this->size) + " bytes)");

        case kind::image_loaded:
            return this->actor + " loaded the image " + this->target + " at " + hex(this->address);

        case kind::boot_services_exited:
            return this->actor + " called ExitBootServices";

        case kind::boot_service_called_late:
            return this->actor + " called " + this->target + " after ExitBootServices, when it is gone";

        case kind::interrupt_vector_set:
            return this->actor + " set the handler of " + this->target;

        case kind::disk_written:
            return this->actor + " wrote " + std::to_string(this->size) + " sector" + (this->size == 1 ? "" : "s")
                + " of " + this->target + " from sector " + std::to_string(this->address) + " on"
                + (this->value_location.empty() ? "" : ", where " + this->value_location + " is");

        case kind::image_refused:
            return this->actor + " asked for the image " + this->target + ", which may not start";

        case kind::file_changed:
            return this->actor + " " + this->target;

        case kind::acpi_table_installed:
            return this->actor + (this->size == 0 ? " took away the ACPI table " : " installed the ACPI table ")
                + this->target
                + (this->size == 0 ? "" : ", " + std::to_string(this->size) + " bytes, at " + hex(this->address));
        }

        return {};
    }

    // --[ Memory ]----------------------------------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::allocate_pages(
        const uefi::memory_type type,
        const uint64_t pages,
        const uint32_t how,
        const uint64_t address
    )
    {
        if (pages == 0 || pages > (this->ram_top - this->ram_base) / uefi::page_size)
        {
            return 0;
        }

        const auto size = pages * uefi::page_size;

        const auto is_free = [&](const uint64_t start) {
            if (start < this->ram_base || start >= this->ram_top || size > this->ram_top - start)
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

            if (how == uefi::allocate_max_address && address < limit - 1)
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
            this->emu.write_memory(
                start + done, zeros.data(), static_cast<size_t>(std::min<uint64_t>(zeros.size(), size - done))
            );
        }

        this->regions[start] = region{.pages = pages, .type = type};
        this->runtime_memory_changed = this->runtime_memory_changed || uefi::is_runtime(type);
        ++this->map_key;
        this->signal_group(uefi::guids::event_memory_map_change);

        return start;
    }

    bool uefi_emulator::impl::free_pages(const uint64_t address, const uint64_t pages)
    {
        const auto end = address + pages * uefi::page_size;

        if (end <= address || pages > this->ram_top / uefi::page_size)
        {
            return false;
        }

        // A range may be part of an allocation, or go over several.
        std::vector<std::pair<uint64_t, region>> covered{};
        auto entry = this->regions.upper_bound(address);

        for (auto at = address; at < end; ++entry)
        {
            if (covered.empty())
            {
                if (entry == this->regions.begin())
                {
                    return false;
                }

                --entry;
            }

            if (entry == this->regions.end() || entry->first > at || entry->second.fixed
                || entry->first + entry->second.pages * uefi::page_size <= at)
            {
                return false;
            }

            covered.emplace_back(*entry);
            at = entry->first + entry->second.pages * uefi::page_size;
        }

        for (const auto& [start, whole] : covered)
        {
            const auto whole_end = start + whole.pages * uefi::page_size;

            this->regions.erase(start);
            this->runtime_memory_changed = this->runtime_memory_changed || uefi::is_runtime(whole.type);

            if (start < address)
            {
                this->regions[start] = region{.pages = (address - start) / uefi::page_size, .type = whole.type};
            }

            if (whole_end > end)
            {
                this->regions[end] = region{.pages = (whole_end - end) / uefi::page_size, .type = whole.type};
            }
        }

        ++this->map_key;
        this->signal_group(uefi::guids::event_memory_map_change);

        return true;
    }

    namespace
    {
        uint64_t pool_size(const uint64_t size)
        {
            return std::max<uint64_t>((size + 15) & ~uint64_t{15}, 16);
        }
    }

    uint64_t uefi_emulator::impl::allocate_pool(const uefi::memory_type type, const uint64_t size)
    {
        if (size > this->ram_top)
        {
            return 0;
        }

        const auto needed = pool_size(size);

        if (needed >= pool_chunk_pages * uefi::page_size / 2)
        {
            const auto address = this->allocate_pages(type, pages_of(needed));

            if (address != 0)
            {
                this->pool[address] = pool_block{.size = size, .type = type, .own_pages = true};
            }

            return address;
        }

        if (const auto given_back = this->free_blocks.find({type, needed}); given_back != this->free_blocks.end())
        {
            const auto address = given_back->second.back();

            given_back->second.pop_back();

            if (given_back->second.empty())
            {
                this->free_blocks.erase(given_back);
            }

            this->pool[address] = pool_block{.size = size, .type = type};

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

        // A block that has pages of its own gives them back; a small one waits for the next of its size.
        if (!entry->second.own_pages)
        {
            this->free_blocks[{entry->second.type, pool_size(entry->second.size)}].push_back(address);
        }
        else if (const auto region = this->regions.find(address); region != this->regions.end())
        {
            this->free_pages(address, region->second.pages);
        }

        this->pool.erase(entry);

        return true;
    }

    uint64_t uefi_emulator::impl::try_allocate_firmware(const uint64_t size, const uefi::memory_type type)
    {
        const auto address = this->allocate_pool(type, size);

        if (address != 0)
        {
            const std::vector<std::byte> zeros(static_cast<size_t>(size));
            this->emu.write_memory(address, zeros.data(), zeros.size());
        }

        return address;
    }

    uint64_t uefi_emulator::impl::allocate_firmware(const uint64_t size, const uefi::memory_type type)
    {
        const auto address = this->try_allocate_firmware(size, type);

        if (address == 0)
        {
            throw uefi::no_memory_left{};
        }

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

            if (!this->try_read_physical(table + index * 8, entry) || (entry & present) == 0)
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

            if (!this->try_read_physical(table + ((address >> (12 + 9 * level)) & 0x1FF) * 8, entry))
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

    // Where the first bytes of a stretch are in the machine's memory, and how many of them lie there together.
    std::optional<std::pair<uint64_t, size_t>> uefi_emulator::impl::find_memory(
        const uint64_t address,
        const size_t size,
        const bool is_write
    ) const
    {
        if (!this->uses_page_tables)
        {
            return std::pair{address, size};
        }

        const auto physical = this->emu.translate_access(
            address, is_write ? memory_operation::write : memory_operation::read
        );

        const auto up_to_next_page = static_cast<size_t>(uefi::page_size - (address & (uefi::page_size - 1)));

        return physical ? std::optional{std::pair{*physical, std::min(size, up_to_next_page)}} : std::nullopt;
    }

    bool uefi_emulator::impl::try_read_memory(uint64_t address, void* data, size_t size) const
    {
        auto* rest = static_cast<std::byte*>(data);

        while (size != 0)
        {
            const auto place = this->find_memory(address, size, false);

            if (!place || !this->emu.try_read_memory(place->first, rest, place->second))
            {
                return false;
            }

            address += place->second;
            rest += place->second;
            size -= place->second;
        }

        return true;
    }

    bool uefi_emulator::impl::try_write_memory(uint64_t address, const void* data, size_t size)
    {
        const auto* rest = static_cast<const std::byte*>(data);

        while (size != 0)
        {
            const auto place = this->find_memory(address, size, true);

            if (!place)
            {
                return false;
            }

            if (this->writer != 0)
            {
                this->notice_write({.address = place->first, .data = {rest, place->second}, .writer = this->writer});
            }

            if (!this->emu.try_write_memory(place->first, rest, place->second))
            {
                return false;
            }

            address += place->second;
            rest += place->second;
            size -= place->second;
        }

        return true;
    }

    void uefi_emulator::impl::read_memory(const uint64_t address, void* data, const size_t size) const
    {
        if (!this->try_read_memory(address, data, size))
        {
            throw guest_memory_fault(address, size, false);
        }
    }

    void uefi_emulator::impl::write_memory(const uint64_t address, const void* data, const size_t size)
    {
        if (!this->try_write_memory(address, data, size))
        {
            throw guest_memory_fault(address, size, true);
        }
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
            const auto unit = this->read<char16_t>(address + i * sizeof(char16_t));

            if (unit == 0)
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

    uefi_emulator::impl::stub_area uefi_emulator::impl::make_stubs(const uefi::memory_type type, const uint64_t pages)
    {
        // nop word [rax + rax]; nop dword [rax]; and then the trap the firmware answers and the return to the caller.
        constexpr std::array<uint8_t, stub_size> stub{0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x1F,
                                                      0x80, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3, 0xCC, 0xCC, 0xCC,
                                                      0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC};

        const auto base = this->allocate_pages(type, pages);
        const auto end = base + pages * uefi::page_size;

        for (auto address = base; address < end; address += stub_size)
        {
            this->emu.write_memory(address, stub.data(), stub.size());
        }

        return stub_area{.begin = base, .next = base, .end = end};
    }

    uint64_t uefi_emulator::impl::add_service(std::string name, handler function, const bool runtime)
    {
        auto& area = runtime ? this->runtime_stubs : this->boot_stubs;

        if (area.next == area.end)
        {
            throw std::runtime_error("The firmware has no room for another service");
        }

        const auto address = area.next;

        area.next += stub_size;
        this->service_at[address] = this->services.size();
        this->services.push_back(service{.name = std::move(name), .function = std::move(function), .runtime = runtime});

        return address;
    }

    void uefi_emulator::impl::fill_table(
        const uint64_t table,
        const uint64_t first_slot,
        const std::string_view table_name,
        const std::span<const std::string_view> names,
        const std::map<std::string_view, handler>& handlers
    )
    {
        for (size_t i = 0; i < names.size(); ++i)
        {
            const auto name = std::string{table_name} + "." + std::string{names[i]};
            const auto found = handlers.find(names[i]);

            auto function = found != handlers.end()
                ? found->second
                : handler{
                      [this, name](call& c) {
                          this->log.warn("%s is not implemented, called from %s\n", name.c_str(), c.caller().c_str());
                          return uefi::unsupported;
                      },
                  };

            this->write<uint64_t>(
                table + first_slot + i * 8,
                this->add_service(name, std::move(function), table == this->runtime_services)
            );
        }

        this->watch_pointers(table, first_slot + names.size() * 8, table_name, first_slot, names);
    }

    std::optional<uint64_t> uefi_emulator::impl::moved_address(const uint64_t address) const
    {
        const auto range = std::ranges::find_if(this->moved_ranges, [&](const moved_range& r) {
            return address >= r.start && address - r.start < r.size;
        });

        return range == this->moved_ranges.end() ? std::nullopt
                                                 : std::optional{range->moved_to + (address - range->start)};
    }

    uint64_t uefi_emulator::impl::address_before_move(const uint64_t address) const
    {
        const auto range = std::ranges::find_if(this->moved_ranges, [&](const moved_range& r) {
            return address >= r.moved_to && address - r.moved_to < r.size;
        });

        return range == this->moved_ranges.end() ? address : range->start + (address - range->moved_to);
    }

    bool uefi_emulator::impl::is_visible(const variable& entry) const
    {
        return !this->exited_boot_services || (entry.attributes & uefi::variable_runtime_access) != 0;
    }

    std::optional<uint64_t> uefi_emulator::impl::stub_at(const uint64_t address)
    {
        if ((this->emu.reg<uint64_t>(x86_register::cs) & ring_bits) != 0)
        {
            return std::nullopt;
        }

        const auto place = this->emu.translate_access(address, memory_operation::exec);

        if (!place || this->service_at.contains(*place))
        {
            return place;
        }

        // A hypervisor can have its guest run a copy of the page, with a hook in the code of another service or of this
        // one.
        const auto stub = this->address_before_move(address);

        if (!this->emu.in_guest_mode() || !this->service_at.contains(stub))
        {
            return std::nullopt;
        }

        const auto code_from_trap = [this](const uint64_t from) {
            std::array<std::byte, stub_size - trap_offset> code{};
            this->emu.read_memory(from + trap_offset, code.data(), code.size());

            return code;
        };

        return code_from_trap(*place) == code_from_trap(stub) ? std::optional{stub} : std::nullopt;
    }

    // What the system finds in the tables from now on are the addresses it has given (as in EDK II's runtime core): of
    // the services that were patched too, where the patch is in memory of the runtime.
    void uefi_emulator::impl::move_tables()
    {
        const auto own = this->write_as_firmware();

        const auto move = [this](const uint64_t field) {
            this->write<uint64_t>(
                field, this->moved_address(this->read<uint64_t>(field)).value_or(this->read<uint64_t>(field))
            );
        };

        for (size_t i = 0; i < uefi::runtime_services::names.size(); ++i)
        {
            move(this->runtime_services + uefi::runtime_services::first_service + i * sizeof(uint64_t));
        }

        for (const auto field : {
                 uefi::system_table::firmware_vendor,
                 uefi::system_table::runtime_services,
                 uefi::system_table::configuration_table,
             })
        {
            move(this->system_table + field);
        }

        this->update_crc(this->runtime_services);
        this->update_crc(this->system_table);
    }

    instruction_hook_continuation uefi_emulator::impl::dispatch()
    {
        const auto through_page_tables = this->reach_through_page_tables(true);
        const auto address = this->stub_at(this->emu.read_instruction_pointer() - trap_offset);

        if (!address)
        {
            // No service of the firmware: the instruction of a system that has a kernel of its own, or of a program
            // that finds the processor's system calls off.
            this->emu.run_system_call();
            return instruction_hook_continuation::run_instruction;
        }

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

            this->give_back_registers(current);
            this->go_on(std::move(current.then), result);

            return instruction_hook_continuation::finalized_instruction_pointer;
        }

        if (address == this->timer_stub)
        {
            this->take_timer_interrupt();
            return instruction_hook_continuation::finalized_instruction_pointer;
        }

        this->idle_ticks = 0;

        const auto& target = this->services[this->service_at.at(*address)];
        call current{.firmware = *this, .stub = *address};
        const auto stack = this->emu.read_stack_pointer();

        if (!this->try_read_memory(stack, &current.return_address, sizeof(current.return_address)))
        {
            this->fail(target.name + " was called with its stack at " + hex(stack) + ", where no page is mapped");
            return instruction_hook_continuation::skip_instruction;
        }

        // The first calls of a service from a place are logged each, and then every time their number doubles.
        constexpr uint64_t logged_each = 16;

        this->writer = current.return_address;

        const auto count = ++this->call_counts[{*address, current.return_address}];

        if (count <= logged_each)
        {
            this->calls.push_back(target.name);

            this->log.print(
                color::dark_gray, "UEFI %s called from %s\n", target.name.c_str(), current.caller().c_str()
            );
        }
        else if ((count & (count - 1)) == 0)
        {
            this->log.print(
                color::dark_gray,
                "UEFI %s called from %s, for the %" PRIu64 "th time\n",
                target.name.c_str(),
                current.caller().c_str(),
                count
            );
        }

        if (this->exited_boot_services && !target.runtime && count == 1)
        {
            this->observe(
                uefi_observation{
                    .what = uefi_observation::kind::boot_service_called_late,
                    .actor = current.caller(),
                    .target = target.name,
                }
            );
        }

        uefi::status result{};

        try
        {
            result = target.function(current);

            if (!current.deferred)
            {
                this->keep_system_tables();
            }

            // What the service did may have signalled events of the program.
            if (!current.deferred && !this->exited_boot_services && this->has_due_notification())
            {
                current.deferred = true;
                this->run_notifications({answer{result}});
            }
        }
        catch (const guest_memory_fault& e)
        {
            const auto what = target.name + " was called with an address that no page is mapped at: " + e.what() + ", "
                + hex(e.address);

            if (!this->exited_boot_services)
            {
                this->fail(what);
                return instruction_hook_continuation::skip_instruction;
            }

            this->log.warn("UEFI: %s\n", what.c_str());
            result = uefi::invalid_parameter;
            current.deferred = false;
        }
        catch (const uefi::no_memory_left&)
        {
            result = uefi::out_of_resources;
            current.deferred = false;
        }
        catch (const std::exception& e)
        {
            this->fail(target.name + ": " + e.what());
            return instruction_hook_continuation::skip_instruction;
        }

        if (this->watchdog.due != 0 && this->machine_time() >= this->watchdog.due)
        {
            this->reset_machine(
                "The watchdog reset the machine, since the program did not stop it in time: code "
                + uefi::hex(this->watchdog.code) + (this->watchdog.text.empty() ? "" : ", " + this->watchdog.text)
            );
        }

        if (current.deferred)
        {
            return instruction_hook_continuation::finalized_instruction_pointer;
        }

        this->emu.reg(x86_register::rax, result);

        return instruction_hook_continuation::skip_instruction;
    }

    namespace
    {
        // The registers a function of the program has to leave as they are (UEFI 2.10, 2.3.4.2), and where the call is.
        constexpr std::array kept_registers{
            x86_register::rip,
            x86_register::rsp,
            x86_register::rbx,
            x86_register::rbp,
            x86_register::rsi,
            x86_register::rdi,
            x86_register::r12,
            x86_register::r13,
            x86_register::r14,
            x86_register::r15,
        };

        constexpr std::array kept_vectors{
            x86_register::xmm6,
            x86_register::xmm7,
            x86_register::xmm8,
            x86_register::xmm9,
            x86_register::xmm10,
            x86_register::xmm11,
            x86_register::xmm12,
            x86_register::xmm13,
            x86_register::xmm14,
            x86_register::xmm15,
        };
    }

    uefi_emulator::impl::frame uefi_emulator::impl::keep_registers() const
    {
        frame kept{};

        std::ranges::transform(kept_registers, kept.registers.begin(), [this](const auto r) {
            return this->emu.reg<uint64_t>(r);
        });

        for (size_t i = 0; i < kept_vectors.size(); ++i)
        {
            this->emu.read_register(kept_vectors[i], kept.vectors[i].data(), sizeof(kept.vectors[i]));
        }

        kept.vector_control = this->emu.reg<uint32_t>(x86_register::mxcsr);
        kept.float_control = this->emu.reg<uint16_t>(x86_register::fpcw);
        kept.writer = this->writer;

        return kept;
    }

    void uefi_emulator::impl::give_back_registers(const frame& kept)
    {
        for (size_t i = 0; i < kept_registers.size(); ++i)
        {
            this->emu.reg<uint64_t>(kept_registers[i], kept.registers[i]);
        }

        for (size_t i = 0; i < kept_vectors.size(); ++i)
        {
            this->emu.write_register(kept_vectors[i], kept.vectors[i].data(), sizeof(kept.vectors[i]));
        }

        this->emu.reg<uint32_t>(x86_register::mxcsr, kept.vector_control);
        this->emu.reg<uint16_t>(x86_register::fpcw, kept.float_control);
        this->writer = kept.writer;

        if (kept.image != 0)
        {
            this->set_task_priority(kept.task_priority);
        }
    }

    void uefi_emulator::impl::call_guest(
        const uint64_t function,
        const std::span<const uint64_t> arguments,
        steps then,
        const uint64_t image
    )
    {
        this->keep_system_tables();

        auto kept = this->keep_registers();
        kept.then = std::move(then);
        kept.image = image;
        kept.task_priority = this->task_priority;

        constexpr std::array registers{x86_register::rcx, x86_register::rdx, x86_register::r8, x86_register::r9};

        const auto on_stack = arguments.size() > registers.size() ? arguments.size() - registers.size() : 0;
        auto stack = (this->emu.read_stack_pointer() - 0x80) & ~uint64_t{15};

        stack -= (0x20 + on_stack * 8 + 15) & ~uint64_t{15};

        for (size_t i = 0; i < on_stack; ++i)
        {
            this->write<uint64_t>(stack + 0x20 + i * 8, arguments[registers.size() + i]);
        }

        stack -= 8;
        this->write<uint64_t>(stack, this->return_stub);

        this->frames.push_back(std::move(kept));

        for (size_t i = 0; i < registers.size(); ++i)
        {
            this->emu.reg(registers[i], i < arguments.size() ? arguments[i] : uint64_t{0});
        }

        this->emu.reg(x86_register::rsp, stack);
        this->emu.reg(x86_register::rip, function);
    }

    void uefi_emulator::impl::abandon_calls(const size_t first)
    {
        const auto abandoned = this->frames.begin() + static_cast<ptrdiff_t>(first);

        for (const auto& step : std::ranges::subrange{abandoned, this->frames.end()}
                 | std::views::transform(&frame::then) | std::views::join)
        {
            const auto* work = std::get_if<own_work>(&step);
            std::erase_if(this->tasks, [&](const auto& task) { return work && task.id() == work->task; });
        }

        this->frames.erase(abandoned, this->frames.end());
    }

    bool uefi_emulator::impl::take_interrupts(steps& then)
    {
        if (!this->can_be_interrupted())
        {
            return false;
        }

        this->service_devices();

        if (!this->has_interrupt_for_processor())
        {
            return false;
        }

        // The processor takes it before the return it is sent to.
        this->call_guest(this->return_stub + trap_offset + trap_size, {}, std::move(then));

        return true;
    }

    void uefi_emulator::impl::finish_service(const uefi::status result)
    {
        this->keep_system_tables();
        this->emu.reg(x86_register::rax, result);
        this->look_for_due_event();

        // Behind the trap of the service is its return.
        this->emu.reg(x86_register::rip, this->emu.read_instruction_pointer() + trap_size);
    }

    // --[ Tables ]----------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::update_crc(const uint64_t table)
    {
        this->write<uint32_t>(table + uefi::table_header::crc32, 0);

        const auto sum = this->checksum(table, this->read<uint32_t>(table + uefi::table_header::header_size));
        this->write<uint32_t>(table + uefi::table_header::crc32, sum);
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

        this->fill_table(
            this->boot_services, uefi::boot_services::first_service, "BootServices", uefi::boot_services::names, boot
        );

        std::map<std::string_view, handler> runtime{};
        this->register_runtime_services(runtime);

        this->fill_table(
            this->runtime_services,
            uefi::runtime_services::first_service,
            "RuntimeServices",
            uefi::runtime_services::names,
            runtime
        );

        this->build_own_image();
        this->build_console();
        this->build_graphics();

        this->write<uint64_t>(
            this->system_table + uefi::system_table::firmware_vendor,
            this->write_string(u"EDK II", uefi::runtime_services_data)
        );

        this->write<uint32_t>(this->system_table + uefi::system_table::firmware_revision, 0x00010000);
        this->write<uint64_t>(this->system_table + uefi::system_table::runtime_services, this->runtime_services);
        this->write<uint64_t>(this->system_table + uefi::system_table::boot_services, this->boot_services);

        constexpr std::array<std::pair<uint64_t, std::string_view>, 12> fields{
            {
                {uefi::system_table::firmware_vendor, "FirmwareVendor"},
                {uefi::system_table::firmware_revision, "FirmwareRevision"},
                {uefi::system_table::console_in_handle, "ConsoleInHandle"},
                {uefi::system_table::con_in, "ConIn"},
                {uefi::system_table::console_out_handle, "ConsoleOutHandle"},
                {uefi::system_table::con_out, "ConOut"},
                {uefi::system_table::standard_error_handle, "StandardErrorHandle"},
                {uefi::system_table::std_err, "StdErr"},
                {uefi::system_table::runtime_services, "RuntimeServices"},
                {uefi::system_table::boot_services, "BootServices"},
                {uefi::system_table::number_of_table_entries, "NumberOfTableEntries"},
                {uefi::system_table::configuration_table, "ConfigurationTable"},
            },
        };

        for (const auto& [offset, name] : fields)
        {
            this->watch_field(this->system_table + offset, "SystemTable." + std::string{name});
        }

        this->watch_pointers(this->system_table, uefi::system_table::size, {}, 0, {});

        this->update_crc(this->boot_services);
        this->update_crc(this->runtime_services);
        this->update_crc(this->system_table);

        // The services that are only names are told apart from those that work.
        uefi::runtime_properties properties{};

        for (const auto& [name, bit] : uefi::runtime_service_bits)
        {
            properties.supported |= runtime.contains(name) ? bit : 0;
        }

        const auto table = this->allocate_firmware(sizeof(properties), uefi::runtime_services_data);
        this->write(table, properties);
        this->set_configuration_table(uefi::guids::runtime_properties_table, table);
    }

    void uefi_emulator::impl::build_own_image()
    {
        constexpr uint64_t size = stub_pages * uefi::page_size;
        const auto protocol = this->allocate_firmware(uefi::loaded_image::size);

        this->write<uint32_t>(protocol + uefi::loaded_image::revision, uefi::loaded_image::revision_value);
        this->write<uint64_t>(protocol + uefi::loaded_image::system_table, this->system_table);
        this->write<uint64_t>(protocol + uefi::loaded_image::image_base, this->boot_stubs.end - size);
        this->write<uint64_t>(protocol + uefi::loaded_image::image_size, size);

        this->write<uint32_t>(
            protocol + uefi::loaded_image::image_code_type, static_cast<uint32_t>(uefi::boot_services_code)
        );

        this->write<uint32_t>(
            protocol + uefi::loaded_image::image_data_type, static_cast<uint32_t>(uefi::boot_services_data)
        );

        this->install_protocol(this->own_image, uefi::guids::loaded_image, protocol);
    }

    // --[ Handles and protocols ]-------------------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::create_handle()
    {
        const auto handle = this->try_allocate_firmware(0x10);

        if (handle != 0)
        {
            this->handles[handle] = {};
            this->handle_order.push_back(handle);
        }

        return handle;
    }

    uefi::status uefi_emulator::impl::install_protocol(
        uint64_t& handle,
        const uefi::guid& protocol,
        const uint64_t interface
    )
    {
        if (handle == 0)
        {
            handle = this->create_handle();
        }

        if (handle == 0)
        {
            return uefi::out_of_resources;
        }

        const auto entry = this->handles.find(handle);

        if (entry == this->handles.end() || this->find_protocol(handle, protocol))
        {
            return uefi::invalid_parameter;
        }

        entry->second.emplace_back(protocol, interface);
        this->handle_changes[handle] = ++this->change_count;
        this->announce_protocol(handle, protocol);

        return uefi::success;
    }

    void uefi_emulator::impl::announce_protocol(const uint64_t handle, const uefi::guid& protocol)
    {
        for (auto& notify : this->protocol_notifies)
        {
            if (notify.protocol == protocol)
            {
                std::erase(notify.handles, handle);
                notify.handles.push_back(handle);
                this->signal_event(notify.event);
            }
        }
    }

    uefi_emulator::impl::protocol_notify* uefi_emulator::impl::find_registration(const uint64_t key)
    {
        const auto found = std::ranges::find(this->protocol_notifies, key, &protocol_notify::key);
        return found == this->protocol_notifies.end() ? nullptr : &*found;
    }

    uefi::status uefi_emulator::impl::uninstall_protocol(
        const uint64_t handle,
        const uefi::guid& protocol,
        const uint64_t interface
    )
    {
        const auto entry = this->handles.find(handle);

        if (entry == this->handles.end())
        {
            return uefi::invalid_parameter;
        }

        const auto installed = std::ranges::find_if(entry->second, [&](const auto& item) {
            return item.first == protocol;
        });

        if (installed == entry->second.end() || installed->second != interface)
        {
            return uefi::not_found;
        }

        entry->second.erase(installed);
        std::erase_if(this->opens, [&](const protocol_open& open) { return open.is_of(handle, protocol); });

        for (auto& notify : this->protocol_notifies)
        {
            if (notify.protocol == protocol)
            {
                std::erase(notify.handles, handle);
            }
        }

        this->handle_changes[handle] = ++this->change_count;

        if (entry->second.empty())
        {
            this->handles.erase(entry);
            this->handle_changes.erase(handle);
            std::erase(this->handle_order, handle);
            this->free_pool(handle);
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

        const auto installed = std::ranges::find_if(entry->second, [&](const auto& item) {
            return item.first == protocol;
        });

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
        const auto found = std::ranges::find_if(this->images, [&](const auto& entry) {
            return entry->handle == handle;
        });

        return found == this->images.end() ? nullptr : found->get();
    }

    uefi_emulator::impl::image* uefi_emulator::impl::find_image_by_address(const uint64_t address)
    {
        const auto found = std::ranges::find_if(this->images, [&](const auto& entry) {
            return address >= entry->base && address - entry->base < entry->size;
        });

        return found == this->images.end() ? nullptr : found->get();
    }

    std::string uefi_emulator::impl::describe_address(const uint64_t address)
    {
        if (const auto* owner_image = this->find_image_by_address(address))
        {
            return owner_image->name + "+" + hex(address - owner_image->base);
        }

        if (const auto behind = this->service_at.upper_bound(address);
            behind != this->service_at.begin() && address - std::prev(behind)->first < stub_size)
        {
            return "the firmware's " + this->services[std::prev(behind)->second].name;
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

            if (magic != 0x5A4D || !this->try_read_virtual(page + 0x3C, headers) || headers >= uefi::page_size - 0x100
                || !this->try_read_virtual(page + headers, signature) || signature != image_signature
                || !this->try_read_virtual(page + headers + 24 + 56, size))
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

            if (this->try_read_virtual(page + headers + 24 + 112 + debug_directory * 8, debug)
                && this->try_read_virtual(page + headers + 24 + 112 + debug_directory * 8 + 4, debug_size))
            {
                for (uint32_t entry = 0; debug != 0 && entry + 28 <= debug_size; entry += 28)
                {
                    uint32_t type{};
                    uint32_t record{};
                    uint32_t record_signature{};

                    if (!this->try_read_virtual(page + debug + entry + 12, type) || type != codeview
                        || !this->try_read_virtual(page + debug + entry + 20, record)
                        || !this->try_read_virtual(page + record, record_signature) || record_signature != 0x53445352)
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

                    const auto file = path.substr(
                        path.find_last_of("\\/") == std::string::npos ? 0 : path.find_last_of("\\/") + 1
                    );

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

            this->log.info(
                "UEFI: there is an image in memory that was not loaded through the firmware: %s at %s\n",
                name.c_str(),
                hex(page).c_str()
            );

            return name + "+" + hex(address - page);
        }

        return none();
    }

    // The registers, and what the arguments of a function point at where they point at memory.
    std::string uefi_emulator::impl::describe_registers()
    {
        constexpr std::array<std::pair<std::string_view, x86_register>, 16> registers{
            {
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
            },
        };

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

                    values += " [" + std::string{name}
                        + (offset < 0 ? "-" + hex(static_cast<uint64_t>(-offset))
                                      : "+" + hex(static_cast<uint64_t>(offset)))
                        + "]=" + hex(value);
                }
            }
        }

        for (const auto& chain : this->settings.watch_text)
        {
            auto pointer = this->emu.reg<uint64_t>(chain.base);

            auto label = std::string{
                std::ranges::find(registers, chain.base, &std::pair<std::string_view, x86_register>::second)->first,
            };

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

                label += offset < 0 ? "-" + hex(static_cast<uint64_t>(-offset))
                                    : "+" + hex(static_cast<uint64_t>(offset));
            }

            const auto printable = [](const uint8_t byte) {
                return byte >= 0x20 && byte < 0x7F;
            };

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
            const auto printable = [](const uint8_t byte) {
                return byte >= 0x20 && byte < 0x7F;
            };

            const auto wide = printable(bytes[0]) && bytes[1] == 0 && printable(bytes[2]) && bytes[3] == 0
                && printable(bytes[4]) && bytes[5] == 0;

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
            const auto indirect = [&](const size_t at) {
                return before[at] == 0xFF && (before[at + 1] & 0x38) == 0x10;
            };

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

    uefi::status uefi_emulator::impl::load_image(
        const std::span<const std::byte> data,
        std::string name,
        const image_origin& origin,
        uint64_t& handle
    )
    {
        region place{};
        uint64_t base{};
        auto status = uefi::load_error;

        try
        {
            status = this->put_image(data, std::move(name), origin, handle, base, place);
        }
        catch (const uefi::damaged_image& e)
        {
            this->log.warn("UEFI: an image is damaged: %s\n", e.what());
        }

        if (status != uefi::success && base != 0)
        {
            this->free_pages(base, place.pages);
        }

        return status;
    }

    // `base` and `place` are the memory the image has so far, for whoever gives it back when the image is not loaded.
    uefi::status uefi_emulator::impl::put_image(
        const std::span<const std::byte> data,
        std::string name,
        const image_origin& origin,
        uint64_t& handle,
        uint64_t& base,
        region& place
    )
    {
        // An image for another processor is a sound one, which only this machine cannot run.
        uint32_t headers{};
        uint32_t signature{};
        uint16_t machine{};

        if (read_at(data, 0x3C, headers) && read_at(data, headers, signature) && signature == image_signature
            && read_at(data, uint64_t{headers} + 4, machine) && machine != machine_x64)
        {
            return uefi::unsupported;
        }

        const auto subsystem = subsystem_of(data);

        if (!subsystem)
        {
            return uefi::load_error;
        }

        if (!is_efi_subsystem(*subsystem))
        {
            return uefi::unsupported;
        }

        const auto optional = uint64_t{headers} + 24;

        const auto section_count = value_at<uint16_t>(data, headers + 6);
        const auto optional_size = value_at<uint16_t>(data, headers + 20);
        const auto entry_point = value_at<uint32_t>(data, optional + 16);
        const auto preferred_base = value_at<uint64_t>(data, optional + 24);
        const auto alignment = std::max<uint64_t>(value_at<uint32_t>(data, optional + 32), uefi::page_size);
        const auto image_size = value_at<uint32_t>(data, optional + 56);
        const auto header_size = value_at<uint32_t>(data, optional + 60);
        const auto directory_count = value_at<uint32_t>(data, optional + 108);

        if (image_size == 0 || header_size > data.size() || header_size > image_size || !std::has_single_bit(alignment))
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

        // An image without its relocations runs at its own address alone.
        constexpr uint16_t relocations_stripped = 1;
        const auto stripped = (value_at<uint16_t>(data, headers + 22) & relocations_stripped) != 0;

        place = region{.pages = pages_of(image_size), .type = type};

        const auto spare = stripped ? 0 : alignment / uefi::page_size - 1;

        const auto room = this->allocate_pages(
            type, place.pages + spare, stripped ? uefi::allocate_address : uefi::allocate_any_pages, preferred_base
        );

        if (room == 0)
        {
            return stripped ? uefi::load_error : uefi::out_of_resources;
        }

        base = stripped ? room : (room + alignment - 1) & ~(alignment - 1);

        const auto in_front = (base - room) / uefi::page_size;
        this->free_pages(room, in_front);
        this->free_pages(base + place.pages * uefi::page_size, spare - in_front);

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

            if (uint64_t{virtual_address} + std::max(virtual_size, copied) > image_size
                || uint64_t{raw_offset} + copied > data.size())
            {
                throw uefi::damaged_image("A section is not in the file or not in the image");
            }

            if (copied != 0)
            {
                this->emu.write_memory(base + virtual_address, data.data() + raw_offset, copied);
            }

            loaded->sections.push_back(
                image_section{
                    .name = section_name.data(),
                    .rva = virtual_address,
                    .size = std::max(virtual_size, raw_size),
                    .executable = (characteristics & section_executable) != 0,
                }
            );
        }

        constexpr uint32_t relocation_directory = 5;

        const auto delta = base - preferred_base;
        const auto is_runtime_driver = *subsystem == subsystem_efi_runtime_driver;

        if ((delta != 0 || is_runtime_driver) && directory_count > relocation_directory)
        {
            const auto directory = optional + 112 + uint64_t{relocation_directory} * 8;

            auto relocations = this->read_relocations(
                base, image_size, value_at<uint32_t>(data, directory), value_at<uint32_t>(data, directory + 4)
            );

            this->relocate(relocations, delta);

            if (is_runtime_driver)
            {
                loaded->relocations = std::move(relocations);
            }
        }

        const auto protocol = this->try_allocate_firmware(uefi::loaded_image::size);

        if (protocol == 0)
        {
            return uefi::out_of_resources;
        }

        this->write<uint32_t>(protocol + uefi::loaded_image::revision, uefi::loaded_image::revision_value);

        this->write<uint64_t>(
            protocol + uefi::loaded_image::parent_handle, origin.parent != 0 ? origin.parent : this->own_image
        );

        this->write<uint64_t>(protocol + uefi::loaded_image::system_table, this->system_table);
        this->write<uint64_t>(protocol + uefi::loaded_image::device_handle, origin.device);

        if (origin.path)
        {
            const auto keep = [this](const std::span<const std::byte> nodes) {
                constexpr std::array<uint8_t, 4> end{
                    uefi::device_path::type_end,
                    uefi::device_path::subtype_end_entire,
                    4,
                    0,
                };

                const auto copy = this->allocate_pool(uefi::boot_services_data, nodes.size() + end.size());

                if (copy != 0)
                {
                    this->emu.write_memory(copy, nodes.data(), nodes.size());
                    this->write(copy + nodes.size(), end);
                }

                return copy;
            };

            loaded->paths = {keep(*origin.path), keep(std::span{*origin.path}.subspan(origin.device_part))};
        }

        this->write<uint64_t>(protocol + uefi::loaded_image::file_path, loaded->paths[1]);
        this->write<uint64_t>(protocol + uefi::loaded_image::image_base, base);
        this->write<uint64_t>(protocol + uefi::loaded_image::image_size, image_size);
        this->write<uint32_t>(protocol + uefi::loaded_image::image_code_type, static_cast<uint32_t>(type));

        // The data type of each kind of image is the one after its code type.
        this->write<uint32_t>(protocol + uefi::loaded_image::image_data_type, static_cast<uint32_t>(type) + 1);

        loaded->loaded_image = protocol;

        handle = 0;

        if (const auto status = this->install_protocol(handle, uefi::guids::loaded_image, protocol);
            status != uefi::success)
        {
            std::ranges::for_each(loaded->paths, [this](const uint64_t path) { this->free_pool(path); });
            this->free_pool(protocol);

            return status;
        }

        // An image that came without a path has the protocol as well, with nothing behind it.
        this->install_protocol(handle, uefi::guids::loaded_image_device_path, loaded->paths[0]);

        constexpr uint32_t resource_directory = 2;

        const auto resources = directory_count > resource_directory
            ? value_at<uint32_t>(data, optional + 112 + resource_directory * 8)
            : 0;

        if (const auto packages = resources != 0 ? this->find_image_packages(base, image_size, resources) : 0)
        {
            this->install_protocol(handle, uefi::guids::hii_package_list, packages);
        }

        loaded->handle = handle;

        // An image that another image writes into is being patched, which is how a boot program takes hold of the
        // next one.
        this->watch_writes_into(*loaded);

        this->log.info(
            "Loaded %s at 0x%" PRIx64 " (entry point 0x%" PRIx64 ")\n",
            loaded->name.c_str(),
            loaded->base,
            loaded->entry_point
        );

        this->watch_places_in(loaded->name, loaded->base);
        loaded->order = this->image_count++;
        this->images_changed = true;
        this->images.push_back(std::move(loaded));

        return uefi::success;
    }

    uefi_image_info uefi_emulator::impl::describe_image(const image& entry) const
    {
        return uefi_image_info{
            .name = entry.name,
            .handle = entry.handle,
            .base = entry.base,
            .size = entry.size,
            .entry_point = entry.entry_point,
            .subsystem = entry.subsystem,
            .started = entry.started,
            .exit_status = entry.exit_status,
        };
    }

    void uefi_emulator::impl::unload_image(const uint64_t handle)
    {
        const auto entry = std::ranges::find_if(this->images, [&](const auto& loaded) {
            return loaded->handle == handle;
        });

        if (entry == this->images.end())
        {
            return;
        }

        // What the image had open is closed. What others installed on its handle stays, and the handle with it.
        std::erase_if(this->opens, [&](const protocol_open& open) { return open.agent == handle; });

        for (const auto& id :
             {uefi::guids::loaded_image, uefi::guids::loaded_image_device_path, uefi::guids::hii_package_list})
        {
            if (const auto interface = this->find_protocol(handle, id))
            {
                this->uninstall_protocol(handle, id, *interface);
            }
        }

        const auto& ended = **entry;
        this->unloaded_images[ended.order] = this->describe_image(ended);
        this->free_pages(ended.base, ended.size / uefi::page_size);
        this->write_watches.erase(ended.base);
        std::ranges::for_each(ended.paths, [this](const uint64_t path) { this->free_pool(path); });
        this->free_pool(ended.loaded_image);

        for (const auto place : this->named_places(ended.name, ended.base))
        {
            // One that is watched by its address stays, whatever is there.
            const auto entry_of = this->watch_hooks.find(place);

            if (entry_of != this->watch_hooks.end()
                && std::ranges::find(this->settings.watched_addresses, place) == this->settings.watched_addresses.end())
            {
                this->watch_hooks.erase(entry_of);
            }
        }

        this->images.erase(entry);
        this->images_changed = true;
    }

    void uefi_emulator::impl::start_image(image& target, step then)
    {
        target.started = true;

        const std::array<uint64_t, 2> arguments{target.handle, this->system_table};
        this->call_guest(target.entry_point, arguments, {std::move(then), image_over{target.handle}}, target.handle);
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

    void uefi_emulator::impl::watch_pointers(
        const uint64_t address,
        const uint64_t size,
        const std::string_view table_name,
        const uint64_t first_slot,
        const std::span<const std::string_view> names
    )
    {
        for (size_t i = 0; i < names.size(); ++i)
        {
            this->watch_field(address + first_slot + i * 8, std::string{table_name} + "." + std::string{names[i]});
        }

        // With the boot services their table and the protocols are gone, and the memory is the system's to use. The
        // system table and the runtime services stay.
        const auto notice = [this](const memory_write& write) {
            const auto end = write.address + write.data.size();

            for (auto slot = this->watched_slots.lower_bound(write.address & ~uint64_t{7});
                 slot != this->watched_slots.end() && slot->first < end;
                 ++slot)
            {
                this->notice_pointer(slot->first, write);
            }
        };

        this->watch_writes(address, size, notice, address == this->system_table || address == this->runtime_services);
    }

    void uefi_emulator::impl::watch_writes(
        const uint64_t address,
        const uint64_t size,
        std::function<void(const memory_write&)> notice,
        const bool stays
    )
    {
        auto& watch = this->write_watches[address];
        watch = {.size = size, .notice = std::move(notice), .stays = stays};
        this->update_watch(address, watch);
    }

    // The system uses the memory it was started from as any other and writes there millions of times, so what is not
    // watched any more has no hook either.
    void uefi_emulator::impl::update_watch(const uint64_t address, write_watch& watch)
    {
        if (this->exited_boot_services && !watch.stays)
        {
            watch.hook.reset();
        }
        else if (!watch.hook)
        {
            auto* hook = this->emu.hook_memory_write(
                address,
                static_cast<size_t>(watch.size),
                [this, &watch](cpu_interface&, const uint64_t written, const void* data, const size_t size) {
                    watch.notice({
                        .address = written,
                        .data = {static_cast<const std::byte*>(data), size},
                        .writer = this->emu.read_instruction_pointer(),
                    });
                }
            );

            watch.hook.emplace(this->emu, hook);
        }
    }

    void uefi_emulator::impl::update_watches()
    {
        for (auto& [address, watch] : this->write_watches)
        {
            this->update_watch(address, watch);
        }
    }

    void uefi_emulator::impl::watch_writes_into(const image& target)
    {
        // Once the boot services are left the memory of a boot program is the system's to use again.
        const auto notice = [this, target = &target](const memory_write& write) {
            this->notice_patch(*target, write.address, write.data.size(), write.writer);
        };

        this->watch_writes(target.base, target.size, notice, target.subsystem == subsystem_efi_runtime_driver);
    }

    void uefi_emulator::impl::notice_write(const memory_write& write)
    {
        const auto end = write.address + write.data.size();
        auto next = this->write_watches.upper_bound(write.address);

        if (next != this->write_watches.begin())
        {
            --next;
        }

        for (; next != this->write_watches.end() && next->first < end; ++next)
        {
            const auto& [start, watch] = *next;

            if (!watch.hook)
            {
                continue;
            }

            const auto first = std::max(start, write.address);
            const auto last = std::min(start + watch.size, end);

            if (first < last)
            {
                const auto part = write.data.subspan(
                    static_cast<size_t>(first - write.address), static_cast<size_t>(last - first)
                );

                watch.notice({.address = first, .data = part, .writer = write.writer});
            }
        }
    }

    uint64_t uefi_emulator::impl::value_after(const uint64_t slot, const memory_write& write) const
    {
        std::array<std::byte, sizeof(uint64_t)> bytes{};
        this->emu.read_memory(slot, bytes.data(), bytes.size());

        for (size_t i = 0; i < bytes.size(); ++i)
        {
            const auto place = slot + i - write.address;
            bytes[i] = place < write.data.size() ? write.data[static_cast<size_t>(place)] : bytes[i];
        }

        return std::bit_cast<uint64_t>(bytes);
    }

    // Whether two places are in the same image.
    static bool is_same_image(const std::string_view place, const std::string_view other)
    {
        return place.substr(0, place.find('+')) == other.substr(0, other.find('+'));
    }

    void uefi_emulator::impl::notice_pointer(const uint64_t slot, const memory_write& write)
    {
        const auto& name = this->watched_slots.at(slot);
        const auto service = !name.starts_with("SystemTable.");
        const auto value = this->value_after(slot, write);

        if (value == this->value_after(slot, {}))
        {
            return;
        }

        uefi_observation seen{
            .what = service ? uefi_observation::kind::service_replaced : uefi_observation::kind::table_changed,
            .actor = this->describe_address(write.writer),
            .target = name,
            .address = slot,
            .size = write.data.size(),
            .value = value,
            .value_location = this->describe_address(value),
        };

        // A pointer that is written byte by byte is replaced once.
        const auto in_parts = write.address > slot || write.address + write.data.size() < slot + sizeof(value);

        if (in_parts && !this->observations.empty())
        {
            const auto& last = this->observations.back();

            if (last.what == seen.what && last.address == slot && last.size < sizeof(value)
                && is_same_image(last.actor, seen.actor))
            {
                this->observations.pop_back();
            }
        }

        this->observe(std::move(seen));
    }

    void uefi_emulator::impl::notice_patch(
        const image& target,
        const uint64_t address,
        const uint64_t size,
        const uint64_t whose
    )
    {
        if (this->find_image_by_address(whose) == &target)
        {
            return;
        }

        const auto rva = address - target.base;

        const auto section = std::ranges::find_if(target.sections, [&](const image_section& s) {
            return rva >= s.rva && rva - s.rva < s.size;
        });

        // Bytes written one after the other by the same image are one patch.
        auto actor = this->describe_address(whose);

        if (!this->observations.empty())
        {
            auto& last = this->observations.back();

            if (last.what == uefi_observation::kind::image_patched && is_same_image(last.actor, actor)
                && last.address + last.size == address)
            {
                last.size += size;
                return;
            }
        }

        this->observe(
            uefi_observation{
                .what = uefi_observation::kind::image_patched,
                .actor = std::move(actor),
                .target = target.name + "+" + hex(rva)
                    + (section == target.sections.end() ? "" : " (" + section->name + ")"),
                .address = address,
                .size = size,
            }
        );
    }

    void uefi_emulator::impl::notice_gates(const uint64_t table, const memory_write& write)
    {
        // The table is the firmware's for as long as the processor uses it. A program that has loaded its own leaves
        // this one behind as memory.
        x86_64_emulator::descriptor_table_register current{};

        if (!this->emu.read_descriptor_table(static_cast<int>(x86_register::idtr), current)
            || this->translate(current.base).value_or(current.base) != table)
        {
            return;
        }

        constexpr uint64_t gate_size = 16;
        const auto last_vector = (write.address + write.data.size() - 1 - table) / gate_size;

        for (auto vector = (write.address - table) / gate_size; vector <= last_vector; ++vector)
        {
            const auto gate = table + vector * gate_size;

            const auto stays = [&](const uint64_t half) {
                return this->value_after(half, write) == this->value_after(half, {});
            };

            if ((stays(gate) && stays(gate + gate_size / 2))
                || (!this->observations.empty()
                    && this->observations.back().what == uefi_observation::kind::interrupt_vector_set
                    && this->observations.back().address == gate))
            {
                continue;
            }

            this->observe(
                uefi_observation{
                    .what = uefi_observation::kind::interrupt_vector_set,
                    .actor = this->describe_address(write.writer),
                    .target = "interrupt vector " + std::to_string(vector),
                    .address = gate,
                    .size = std::min<uint64_t>(write.data.size(), gate_size),
                }
            );
        }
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

    void uefi_emulator::impl::reset_machine(std::string reason)
    {
        this->was_reset = this->was_reset || !this->should_stop;
        this->fail(std::move(reason));
    }

    std::shared_ptr<uefi_remains> uefi_emulator::impl::take_remains()
    {
        utils::buffer_serializer clock_state{};
        this->real_time_clock->serialize(clock_state);

        return std::make_shared<uefi_remains>(uefi_remains{
            .settings = this->settings,
            .callbacks = this->callbacks,
            .disk = std::move(this->disk),
            .more_disks = std::move(this->more_disks),
            .variables = this->variable_rules.file_contents(),
            .started = this->started,
            .real_time_clock = clock_state.move_buffer(),
            .tpm = this->tpm ? this->tpm->kept() : std::vector<uint8_t>{},
            .time_zone = this->time_zone,
            .daylight = this->daylight,
            .machine_time = this->machine_time(),
            .executed = this->executed,
            .looked_after = this->looked_after,
            .next_state = this->next_state,
            .next_input = this->next_input,
            .next_input_by_time = this->next_input_by_time,
            .begun_early = this->begun_early,
            .capsules = std::move(this->kept_capsules),
            .program_fingerprint = this->program_fingerprint,
        });
    }

    void uefi_emulator::impl::pause(std::string reason)
    {
        this->paused = this->paused || !this->should_stop;
        this->fail(std::move(reason));
    }

    void uefi_emulator::impl::log_state()
    {
        this->log.info("UEFI: the registers:%s\n", this->describe_registers().c_str());
        this->log.info("UEFI: it was called from: %s\n", this->describe_stack().c_str());
    }

    // The end of a run by a fault of the program: where the processor stood goes into the log with it.
    void uefi_emulator::impl::fail_with_state(std::string reason)
    {
        const auto already_stopping = this->should_stop;

        this->fail(std::move(reason));

        if (!already_stopping)
        {
            this->log_state();
        }
    }

    void uefi_emulator::impl::setup_hooks()
    {
        this->emu.hook_instruction(x86_hookable_instructions::syscall, [this](cpu_interface&, uint64_t) {
            return this->dispatch();
        });

        const auto read_counter = [this](cpu_interface&, uint64_t) {
            const auto ticks = this->timestamp_counter();
            this->emu.reg(x86_register::rax, uint64_t{static_cast<uint32_t>(ticks)});
            this->emu.reg(x86_register::rdx, ticks >> 32);

            return instruction_hook_continuation::skip_instruction;
        };

        this->emu.hook_instruction(x86_hookable_instructions::rdtsc, read_counter);
        this->emu.hook_instruction(x86_hookable_instructions::rdtscp, read_counter);

        const auto take_exception = [this](const int raw_interrupt) {
            // An exception goes to the handler the program has for it. One it has none for ends the run.
            if (this->deliver_exception(raw_interrupt))
            {
                return;
            }

            const auto interrupt = raw_interrupt & interrupt_vector_mask;
            constexpr int page_fault = 14;

            auto what = "Exception " + std::to_string(interrupt) + " at "
                + this->describe_address(this->emu.read_instruction_pointer());

            if (interrupt == page_fault)
            {
                const auto address = this->emu.reg<uint64_t>(x86_register::cr2);

                what += ": no page is mapped at " + hex(address)
                    + " (the entries of the page tables on the way to it: " + this->describe_translation(address) + ")";
            }

            this->fail_with_state(std::move(what));
        };

        this->emu.hook_interrupt([take_exception](cpu_interface&, const int raw_interrupt) {
            take_exception(raw_interrupt);
        });

        // An instruction the processor does not have is its exception 6, which the backend tells of by itself.
        this->emu.hook_instruction(x86_hookable_instructions::invalid, [take_exception](cpu_interface&, uint64_t) {
            constexpr int invalid_opcode = 6;

            take_exception(invalid_opcode);

            return instruction_hook_continuation::skip_instruction;
        });

        this->emu.hook_memory_violation([this](
                                            cpu_interface&,
                                            const uint64_t address,
                                            const size_t size,
                                            const memory_operation operation,
                                            const memory_violation_type type
                                        ) {
            std::string_view what{"execute"};

            if (operation == memory_permission::read || operation == memory_permission::write)
            {
                what = operation == memory_permission::read ? "read" : "write";
            }

            if (type == memory_violation_type::unmapped && what != "execute" && this->leave_unanswered(address))
            {
                this->log.print(
                    color::dark_gray,
                    "UEFI: %s asked for a %s at 0x%" PRIx64 ", where no device answers\n",
                    this->describe_address(this->emu.read_instruction_pointer()).c_str(),
                    std::string{what}.c_str(),
                    address
                );

                return memory_violation_continuation::resume;
            }

            this->fail_with_state(
                this->describe_address(this->emu.read_instruction_pointer()) + " tried to " + std::string{what} + " "
                + std::to_string(size) + " byte(s) at " + hex(address) + ", which is "
                + (type == memory_violation_type::unmapped ? "no memory of the machine" : "protected")
            );

            return memory_violation_continuation::stop;
        });

        this->watch_addresses();
    }

    void uefi_emulator::impl::watch_addresses()
    {
        for (const auto watched : this->settings.watched_addresses)
        {
            this->watch(watched);
        }
    }

    void uefi_emulator::impl::watch(const uint64_t address)
    {
        if (this->watch_hooks.contains(address))
        {
            return;
        }

        auto* hook = this->emu.hook_memory_execution(address, [this](cpu_interface&, const uint64_t place) {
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

            // A run that goes on from the watched place it was stopped at has told of it already.
            const auto told = std::exchange(this->told_place, std::nullopt) == place
                && this->emu.counted_instructions() == 1;

            if (told || this->executed < this->settings.watch_after
                || !std::ranges::all_of(this->settings.watch_if, holds))
            {
                return;
            }

            this->watch_hits.push_back(place);

            const auto values = this->describe_registers();
            this->log.info("UEFI: at %s:%s\n", this->describe_address(place).c_str(), values.c_str());
            this->log.info("UEFI: it was called from: %s\n", this->describe_stack().c_str());

            if (this->settings.stop_at_watch)
            {
                this->told_place = place;

                this->pause(
                    "The processor came to " + this->describe_address(place) + ", a watched place the run was to end at"
                );
            }
        });

        this->watch_hooks.emplace(address, scoped_hook{this->emu, hook});
    }

    std::vector<uint64_t> uefi_emulator::impl::named_places(const std::string_view image, const uint64_t base) const
    {
        std::vector<uint64_t> places{};

        for (const auto& [name, offset] : this->settings.watched_places)
        {
            if (std::ranges::equal(name, image, [](const char a, const char b) {
                    return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
                }))
            {
                places.push_back(base + offset);
            }
        }

        return places;
    }

    void uefi_emulator::impl::watch_places_in(const std::string_view image, const uint64_t base)
    {
        std::ranges::for_each(this->named_places(image, base), [this](const uint64_t place) { this->watch(place); });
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
                this->write<uint64_t>(
                    directory + entry * 8,
                    (gigabyte * entries + entry) * large_page_size | present_and_writable | large_page
                );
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
        this->emu.write_system_register(
            uefi::msr::feature_control, uefi::msr::feature_control_locked | uefi::msr::vmx_allowed
        );

        // Strings are moved the fast way, and of the rest the register says what CPUID does.
        if (this->emu.processor_make() == x86_processor::intel)
        {
            this->emu.write_system_register(
                uefi::msr::misc_enable,
                uefi::msr::fast_strings | uefi::msr::no_branch_trace_store | uefi::msr::no_event_sampling
                    | uefi::msr::monitor_and_wait
            );
        }

        // And the memory type range registers, which are on: memory is write-back; the 640 KiB at the bottom have
        // fixed ranges that say so again, and those from there to 1 MiB stay at not cached; and one variable range
        // takes what lies between the end of the memory and 4 GiB, where the devices of a PC answer, out of the
        // caches.
        const auto hole = four_gigabytes - this->device_memory_base;
        constexpr auto addresses = (uint64_t{1} << uefi::physical_address_bits) - 1;

        this->emu.write_system_register(uefi::msr::fixed_ranges_64k, uefi::msr::every_range_write_back);
        this->emu.write_system_register(uefi::msr::fixed_ranges_16k, uefi::msr::every_range_write_back);

        this->emu.write_system_register(
            uefi::msr::variable_range_base, this->device_memory_base | uefi::msr::uncacheable
        );

        this->emu.write_system_register(
            uefi::msr::variable_range_mask, (~(hole - 1) & addresses) | uefi::msr::range_valid
        );

        this->emu.write_system_register(
            uefi::msr::default_memory_type,
            uefi::msr::ranges_enabled | uefi::msr::fixed_ranges_enabled | uefi::msr::write_back
        );
    }

    void uefi_emulator::impl::run_stretch()
    {
        // The processor runs up to the next event of a device, and while a device counts time the time it runs is the
        // machine's.
        if (!this->unfinished)
        {
            const auto now = this->machine_time();

            this->unfinished = stretch{
                .counts_time = this->devices_are_awake(),
                .began = now,
                .event_besides_inputs = this->next_event_besides_inputs(),
            };

            this->measure_stretch();
            this->emu.forget_translations();
        }

        auto& current = *this->unfinished;
        const auto part = this->up_to_next_state(current.left);

        try
        {
            if (!this->interrupted.empty())
            {
                const auto through_page_tables = this->reach_through_page_tables(true);

                this->go_on(std::exchange(this->interrupted, {}));
            }

            if (current.left != 0 && !this->should_stop)
            {
                this->in_stretch = true;
                this->emu.start(static_cast<size_t>(part));
            }
        }
        catch (const std::exception& e)
        {
            this->fail(e.what());
        }

        const auto run = std::min(this->run_of_stretch(), current.length - current.left + part);

        this->in_stretch = false;

        if (this->paused)
        {
            // The instruction at a watched place is counted, and has not run.
            current.left -= std::min<uint64_t>(
                this->emu.counted_instructions() - (this->told_place ? 1 : 0), current.left
            );

            return;
        }

        // A processor that halts waits out its stretch, if nothing waits for it. While the firmware's clock wakes it,
        // it waits by that. What waits for the guest of a hypervisor may be masked there, so a guest waits in any case.
        const auto goes_on = this->halted && !this->emu.in_guest_mode() && this->halt_is_over();
        this->halted = this->halted && !goes_on;

        const auto wakes_with_clock = this->halted && !this->apic.requested.any()
            && this->next_tick_for_halted().has_value();

        const auto ends_here = std::exchange(this->stretch_is_over, false) || goes_on || wakes_with_clock
            || this->should_stop;

        if (part < current.left && !ends_here && !this->halted)
        {
            current.left -= part;
            return;
        }

        const auto length = ends_here ? run : current.length;
        this->executed += length;
        this->run_time += current.counts_time ? length : 0;
        this->unfinished.reset();
    }

    uint64_t uefi_emulator::impl::executed_instructions() const
    {
        return this->executed + (this->unfinished ? this->run_of_stretch() : 0);
    }

    // What is done between two stretches of the run, besides what the devices do.
    void uefi_emulator::impl::look_after_the_run()
    {
        this->start_due_inputs();

        const auto before = std::exchange(this->looked_after, this->executed);

        const auto has_passed = [&](const uint64_t interval) {
            return interval != 0 && before / interval < this->executed / interval;
        };

        if (has_passed(this->settings.sample_interval))
        {
            // Where a program is that has gone quiet: the place, the ring, and the return addresses on its stack.
            this->samples.push_back(this->executed);

            this->log.info(
                "UEFI: after %" PRIu64 " instructions the processor is at %s in ring %d%s, called from: %s\n",
                this->executed,
                this->describe_address(this->emu.read_instruction_pointer()).c_str(),
                static_cast<int>(this->emu.reg<uint64_t>(x86_register::cs) & ring_bits),
                this->emu.in_guest_mode() ? ", as the guest of the program's hypervisor" : "",
                this->describe_stack().c_str()
            );
        }

        if (has_passed(this->settings.progress_interval) && this->callbacks.on_progress)
        {
            this->callbacks.on_progress(this->executed);
        }

        this->hand_over_due_states();

        if (this->callbacks.on_poll)
        {
            this->callbacks.on_poll();
        }
    }

    void uefi_emulator::impl::run()
    {
        if (this->incomplete)
        {
            throw std::runtime_error(
                "The machine cannot run: the state it was to go on from was not loaded to its end"
            );
        }

        if (std::exchange(this->paused, false))
        {
            this->should_stop = false;
            this->stop_reason.clear();
        }

        while (!this->should_stop)
        {
            if (this->settings.instruction_limit != 0 && this->executed >= this->settings.instruction_limit)
            {
                this->pause(
                    "The program ran for the " + std::to_string(this->settings.instruction_limit)
                    + " instructions it was given"
                );

                this->log_state();
                break;
            }

            // A run that was stopped while the processor waited, halted, goes on with the wait.
            if (!this->halted)
            {
                this->run_stretch();
            }

            if (this->unfinished && !this->should_stop)
            {
                this->hand_over_due_states();
                continue;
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
                this->look_after_the_run();
            }
        }
    }

    void uefi_emulator::impl::map_machine_memory(
        const uint64_t address,
        const uint64_t size,
        const memory_permission permissions
    )
    {
        const auto& buffer = this->host_memory
                                 .emplace(address, utils::shared_host_buffer::create_private(static_cast<size_t>(size)))
                                 .first->second;

        if (!this->memory.allocate_host_memory(address, buffer.size(), buffer.data(), permissions))
        {
            throw std::runtime_error("The machine's memory cannot be made");
        }
    }

    bool uefi_emulator::impl::starts_from_disk() const
    {
        return this->settings.image.empty();
    }

    const std::filesystem::path& uefi_emulator::impl::given_file() const
    {
        return this->starts_from_disk() ? this->settings.disk_image : this->settings.image;
    }

    std::vector<std::byte> uefi_emulator::impl::read_given_image()
    {
        if (!this->starts_from_disk())
        {
            return uefi::read_file(this->settings.image);
        }

        const auto* system = this->file_system_at(this->boot_device);

        if (!system)
        {
            throw std::runtime_error(
                "The partition to start from on the disk in " + utf8_path_string(this->partition)
                + " has no FAT file system, which is the one a firmware reads"
            );
        }

        auto data = this->read_file_of(*system, uefi::file_of_a_drive);

        if (!data)
        {
            throw std::runtime_error(
                "The disk in " + utf8_path_string(this->settings.disk_image)
                + " starts no machine like this one: " + uefi::to_utf8(uefi::file_of_a_drive) + " is not on it"
            );
        }

        return std::move(*data);
    }

    std::u16string uefi_emulator::impl::path_of_given_image() const
    {
        if (this->starts_from_disk())
        {
            return std::u16string{uefi::file_of_a_drive};
        }

        std::error_code error{};
        auto relative = std::filesystem::relative(this->settings.image, this->partition, error);

        if (error || relative.empty() || relative.native().starts_with(std::filesystem::path{".."}.native()))
        {
            relative = this->settings.image.filename();

            this->log.warn(
                "UEFI: %s is not on the partition the firmware serves, %s: the path the program is told, \\%s, is %s\n",
                utf8_path_string(this->settings.image).c_str(),
                utf8_path_string(this->partition).c_str(),
                utf8_path_string(relative).c_str(),
                exists(this->partition / relative, error) ? "that of another file" : "that of no file there"
            );
        }

        auto file = u"\\" + relative.generic_u16string();
        std::ranges::replace(file, u'/', u'\\');

        return file;
    }

    uefi_emulator::impl::image_origin uefi_emulator::impl::first_image_origin()
    {
        // The path of the image is the one of its device and a node with the file's.
        image_origin origin{.device = this->boot_device};

        auto& path = origin.path.emplace(
            this->read_device_path(*this->find_protocol(this->boot_device, uefi::guids::device_path))
        );

        origin.device_part = path.size();

        const auto node = uefi::file_path_node(this->path_of_given_image());
        path.insert(path.end(), node.begin(), node.end());

        return origin;
    }

    uefi_emulator::impl::impl(uefi_emulator& owner, uefi_remains&& remains)
        : owner(owner),
          emu(*owner.emu_),
          memory(
              *owner.emu_,
              memory_layout{
                  .allocation_granularity = uefi::page_size,
                  .min_mmap_address = 0,
                  .max_mmap_end = 0x0000800000000000ULL,
                  .default_mmap_base = 0x0000700000000000ULL,
              }
          ),
          log(owner.log),
          settings(std::move(remains.settings)),
          callbacks(std::move(remains.callbacks))
    {
        const auto is_restart = remains.disk != nullptr;

        constexpr uint64_t least_memory = 0x4000000;
        constexpr uint64_t most_memory = 0xC0000000;

        this->ram_top = std::clamp<uint64_t>(
            this->settings.memory_size & ~(uefi::page_size - 1), least_memory, most_memory
        );

        uefi::check_inputs(this->settings.input);
        this->sort_inputs();
        std::ranges::sort(this->settings.state_at);
        this->settle_network();

        if (is_restart)
        {
            this->disk = std::move(remains.disk);
            this->more_disks = std::move(remains.more_disks);
            this->disk->find_partitions();
            std::ranges::for_each(this->more_disks, [](const auto& other) { other->find_partitions(); });
            this->started = remains.started;
            this->time_zone = remains.time_zone;
            this->daylight = remains.daylight;
            this->idled = remains.machine_time;
            this->executed = remains.executed;
            this->program_fingerprint = remains.program_fingerprint;
            this->looked_after = remains.looked_after;
            this->next_state = remains.next_state;
            this->next_input = remains.next_input;
            this->next_input_by_time = remains.next_input_by_time;
            this->begun_early = std::move(remains.begun_early);
        }
        else if (this->settings.clock_start)
        {
            this->started = std::chrono::system_clock::time_point{std::chrono::seconds{*this->settings.clock_start}};
        }

        this->map_machine_memory(0, low_memory_top, memory_permission::all);
        this->map_machine_memory(high_memory_base, this->ram_top - high_memory_base, memory_permission::all);

        // The first page is the firmware's for good, so that no allocation is at address 0.
        this->regions[0] = region{.pages = 1, .type = uefi::boot_services_data, .fixed = true};

        this->regions[low_memory_top] = region{
            .pages = (high_memory_base - low_memory_top) / uefi::page_size,
            .type = uefi::reserved_memory,
            .fixed = true,
        };

        // What lies behind the memory, from a power of two below 4 GiB on, is for the registers of devices.
        auto hole = four_gigabytes / 2;

        while (four_gigabytes - hole < this->ram_top && hole > uefi::page_size)
        {
            hole /= 2;
        }

        this->device_memory_base = four_gigabytes - hole;
        this->pci_memory_base = this->device_memory_base;
        this->setup_hooks();
        this->build_devices();

        if (is_restart)
        {
            this->real_time_clock->go_on(remains.real_time_clock);
        }

        this->settings.tpm = this->settings.tpm || !this->settings.tpm_state.empty();

        if (this->settings.tpm)
        {
            this->add_tpm(remains.tpm);
        }

        this->boot_stubs = this->make_stubs(uefi::boot_services_code, stub_pages);
        this->runtime_stubs = this->make_stubs(uefi::runtime_services_code, 1);
        this->return_stub = this->add_service("return to the firmware", {}, true);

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

        // The table of interrupt handlers has all its 256 entries, and only the one of the firmware's clock leads
        // anywhere: what the firmware does about another interrupt is the emulator's to do. A program that writes an
        // entry handles that interrupt itself.
        constexpr uint64_t idt_size = 256 * uefi::firmware_timer::gate_size;
        const auto idt = this->allocate_pages(uefi::boot_services_data, 1);

        this->emu.load_idt(idt, static_cast<uint32_t>(idt_size - 1));
        this->build_page_tables();
        this->build_timer_interrupt(idt);

        this->watch_writes(
            idt, idt_size, [this, idt](const memory_write& write) { this->notice_gates(idt, write); }, true
        );

        // A segment register has a hidden part that only a load from the table fills, and a hypervisor hands it on to
        // its guest. After a reset the registers of the x87 unit are not empty, and no exception of it has a mask (UEFI
        // 2.10, 2.3.4): fninit; mov ax, data; mov ss, ax and the others; push code; lea rax, [behind]; push rax; retfq.
        constexpr std::array<uint8_t, 29> first_steps{
            0xDB, 0xE3, 0x66,          0xB8, data_selector, 0x00, 0x8E, 0xD0, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xE0, 0x8E,
            0xE8, 0x6A, code_selector, 0x48, 0x8D,          0x05, 0x03, 0x00, 0x00, 0x00, 0x50, 0x48, 0xCB, 0xCC,
        };

        constexpr size_t instructions = 11;
        constexpr uint64_t code_offset = 0x100;

        this->emu.reg<uint16_t>(x86_register::cs, code_selector);
        this->emu.write_memory(gdt + code_offset, first_steps.data(), first_steps.size());
        this->emu.reg(x86_register::rsp, gdt + uefi::page_size);
        this->emu.reg(x86_register::rip, gdt + code_offset);
        this->emu.start(instructions);
        this->emu.reg(x86_register::rax, uint64_t{0});

        this->emu.reg<uint32_t>(x86_register::mxcsr, uefi::initial_vector_control);

        this->build_tables();

        if (this->tpm != nullptr)
        {
            this->reserve_measurement_logs();
        }

        this->build_platform_tables();
        this->build_machine_description();
        this->build_performance_table();
        this->show_logo();
        this->build_drives();
        this->build_utilities();
        this->build_decompression();
        this->build_memory_attributes();
        this->build_table_protocol();
        this->build_reset_notification();
        this->build_pci_protocols();
        this->build_network();
        this->build_package_database();
        this->build_security_protocols();

        if (this->tpm != nullptr)
        {
            this->build_tcg2_protocol();
        }

        this->build_debug_tables();

        const auto stack = this->allocate_pages(uefi::boot_services_data, stack_pages);
        this->emu.reg(x86_register::rsp, stack + stack_pages * uefi::page_size - 0x100);

        // Behind everything that is at the same place in each machine of these settings.
        this->add_partitions();
        this->hand_over_capsules(remains.capsules);

        this->seed_variables(remains.variables);

        std::optional<uint16_t> given{};

        if (!is_restart)
        {
            given = this->option_of_given_image();

            uefi::fingerprint program{};
            program.add(std::span<const std::byte>{this->read_given_image()});
            this->program_fingerprint = program.value();
        }

        if (is_restart || !this->settings.variable_file.empty())
        {
            this->raise_monotonic_count();
        }

        if (this->tpm != nullptr)
        {
            this->begin_measured_boot();
        }

        this->offer_drives();
        this->begin_boot(given);
    }

    uefi::status uefi_emulator::impl::start_boot_entry(const boot_entry& entry, const std::span<const std::byte> data)
    {
        const auto allowed = this->authorize_image(data, entry.origin);

        if (allowed != uefi::success)
        {
            this->observe(
                uefi_observation{
                    .what = uefi_observation::kind::image_refused,
                    .actor = "the firmware",
                    .target = uefi::to_utf8(file_of(entry.origin)),
                }
            );

            return allowed;
        }

        uint64_t handle{};

        this->note_boot_time(uefi::acpi::fpdt::times::loader_loaded);

        const auto status = this->load_image(data, entry.name, entry.origin, handle);

        if (status != uefi::success)
        {
            return status;
        }

        this->measure_image(data, handle, entry.origin.device);

        auto& target = *this->find_image(handle);

        if (!entry.load_options.empty())
        {
            const auto options = this->allocate_firmware(entry.load_options.size());
            this->emu.write_memory(options, entry.load_options.data(), entry.load_options.size());

            this->write<uint32_t>(
                target.loaded_image + uefi::loaded_image::load_options_size,
                static_cast<uint32_t>(entry.load_options.size())
            );

            this->write<uint64_t>(target.loaded_image + uefi::loaded_image::load_options, options);
        }

        // The time a boot manager gives a boot option to stop the watchdog or to leave the boot services
        // (UEFI 2.10, 3.1.2).
        constexpr uint64_t boot_option_seconds = 5 * 60;

        this->start_watchdog(boot_option_seconds);
        this->turn_interrupts(true);
        this->note_boot_time(uefi::acpi::fpdt::times::loader_started);
        this->start_image(target, option_over{.handle = handle, .reconnects = entry.reconnects});

        return uefi::success;
    }

    uefi_emulator::uefi_emulator(std::unique_ptr<x86_64_emulator> emu, uefi_settings settings, uefi_callbacks callbacks)
        : emu_(std::move(emu))
    {
        this->impl_ = std::make_unique<impl>(
            *this, uefi_remains{.settings = std::move(settings), .callbacks = std::move(callbacks)}
        );
    }

    uefi_emulator::uefi_emulator(std::unique_ptr<x86_64_emulator> emu, const std::shared_ptr<uefi_remains>& remains)
        : emu_(std::move(emu))
    {
        this->impl_ = std::make_unique<impl>(*this, std::move(*remains));
    }

    uefi_emulator::~uefi_emulator() = default;

    void uefi_emulator::start()
    {
        this->impl_->run();
    }

    void uefi_emulator::stop()
    {
        this->impl_->paused = this->impl_->paused || !this->impl_->should_stop;
        this->impl_->should_stop = true;
        this->emu_->stop();
    }

    bool uefi_emulator::can_go_on() const
    {
        return this->impl_->paused || !this->impl_->should_stop;
    }

    uint64_t uefi_emulator::executed_instructions() const
    {
        return this->impl_->executed_instructions();
    }

    std::optional<uefi::status> uefi_emulator::exit_status() const
    {
        return this->impl_->exit_status;
    }

    const std::string& uefi_emulator::stop_reason() const
    {
        return this->impl_->stop_reason;
    }

    bool uefi_emulator::was_reset() const
    {
        return this->impl_->was_reset;
    }

    std::shared_ptr<uefi_remains> uefi_emulator::take_remains()
    {
        return this->impl_->take_remains();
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
        auto ordered = this->impl_->unloaded_images;

        for (const auto& entry : this->impl_->images)
        {
            ordered[entry->order] = this->impl_->describe_image(*entry);
        }

        std::vector<uefi_image_info> result{};
        std::ranges::copy(ordered | std::views::values, std::back_inserter(result));

        for (const auto& [base, image] : this->impl_->mapped_images)
        {
            result.push_back(
                uefi_image_info{
                    .name = image.second,
                    .base = base,
                    .size = image.first,
                    .started = true,
                    .mapped = true,
                }
            );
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

        return address <= top && data.size() <= top - address
            && this->emu_->try_read_memory(address, data.data(), data.size());
    }

    uint64_t uefi_emulator::disk_sectors(const size_t drive) const
    {
        const auto* disk = this->impl_->disk_on(drive);
        return disk ? disk->sectors() : 0;
    }

    bool uefi_emulator::read_disk(const uint64_t sector, const std::span<std::byte> data, const size_t drive) const
    {
        const auto* disk = this->impl_->disk_on(drive);
        return disk && disk->read(sector, data);
    }

    x86_64_emulator& uefi_emulator::emu()
    {
        return *this->emu_;
    }
}
