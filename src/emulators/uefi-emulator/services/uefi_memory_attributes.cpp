#include "../uefi_internal.hpp"

// The memory attribute protocol (UEFI 2.10, chapter 37): what a program may do with the pages of its memory, which is
// in the page tables the processor has.

namespace sogen
{
    namespace
    {
        constexpr uint64_t read_protected = 0x2000;
        constexpr uint64_t no_execution = 0x4000;
        constexpr uint64_t read_only = 0x20000;
        constexpr uint64_t every_attribute = read_protected | no_execution | read_only;

        constexpr uint64_t present = 0x1;
        constexpr uint64_t writable = 0x2;
        constexpr uint64_t large_page = 0x80;
        constexpr uint64_t not_executable = uint64_t{1} << 63;
        constexpr uint64_t address_mask = 0x000FFFFFFFFFF000ULL;

        // In the entry of a large page this bit says how it is cached, as the one of a large page does in that of a
        // small one.
        constexpr uint64_t large_page_caching = 0x1000;

        // An entry that has an address is one a program made unreadable.
        constexpr uint64_t attributes_of(const uint64_t entry)
        {
            return ((entry & present) == 0 ? read_protected : 0) | ((entry & writable) == 0 ? read_only : 0)
                | ((entry & not_executable) != 0 ? no_execution : 0);
        }

        constexpr uint64_t span_of(const int level)
        {
            return uint64_t{1} << (12 + 9 * level);
        }
    }

    std::optional<uefi_emulator::impl::page_entry> uefi_emulator::impl::find_page_entry(const uint64_t address) const
    {
        auto table = this->emu.reg<uint64_t>(x86_register::cr3) & address_mask;
        uint64_t above{};

        for (int level = 3; level >= 0; --level)
        {
            const auto place = table + ((address >> (12 + 9 * level)) & 0x1FF) * sizeof(uint64_t);
            uint64_t entry{};

            if (!this->try_read_physical(place, entry) || entry == 0)
            {
                return std::nullopt;
            }

            if (level == 0 || (level < 3 && (entry & large_page) != 0))
            {
                return page_entry{.place = place, .value = entry, .level = level, .above = above};
            }

            if ((entry & present) == 0)
            {
                return std::nullopt;
            }

            above |= attributes_of(entry);
            table = entry & address_mask;
        }

        return std::nullopt;
    }

    uefi::status uefi_emulator::impl::change_page_attributes(
        const uint64_t start,
        const uint64_t size,
        const uint64_t set,
        const uint64_t clear
    )
    {
        const auto end = start + size;

        for (auto address = start; address < end;)
        {
            const auto entry = this->find_page_entry(address);

            if (!entry)
            {
                return uefi::no_mapping;
            }

            address = (address & ~(span_of(entry->level) - 1)) + span_of(entry->level);
        }

        for (auto address = start; address < end;)
        {
            auto entry = *this->find_page_entry(address);
            const auto wanted = (attributes_of(entry.value) | set) & ~clear;
            const auto span = span_of(entry.level);

            if (wanted != attributes_of(entry.value) && ((address & (span - 1)) != 0 || end - address < span))
            {
                // A part of a large page: the page becomes a table of smaller ones that are like it.
                const auto table = this->allocate_pages(uefi::boot_services_data, 1);

                if (table == 0)
                {
                    return uefi::out_of_resources;
                }

                const auto smaller = span_of(entry.level - 1);
                const auto becomes_small = entry.level == 1;

                const auto caching = becomes_small && (entry.value & large_page_caching) != 0 ? large_page
                                                                                              : uint64_t{0};

                const auto like_it = (entry.value & ~large_page_caching & ~(becomes_small ? large_page : 0)) | caching;

                for (uint64_t i = 0; i < uefi::page_size / sizeof(uint64_t); ++i)
                {
                    this->write<uint64_t>(table + i * sizeof(uint64_t), like_it + i * smaller);
                }

                this->write<uint64_t>(entry.place, table | present | writable);

                continue;
            }

            auto value = entry.value & ~(present | writable | not_executable);
            value |= (wanted & read_protected) == 0 ? present : 0;
            value |= (wanted & read_only) == 0 ? writable : 0;
            value |= (wanted & no_execution) != 0 ? not_executable : 0;

            this->write<uint64_t>(entry.place, value);
            address = (address & ~(span - 1)) + span;
        }

        // The processor forgets what it knows of the tables when it is given them anew.
        this->emu.reg<uint64_t>(x86_register::cr3, this->emu.reg<uint64_t>(x86_register::cr3));

        return uefi::success;
    }

    void uefi_emulator::impl::build_memory_attributes()
    {
        const auto check_range = [](const uint64_t start, const uint64_t size) {
            if (size == 0 || start + size < start)
            {
                return uefi::invalid_parameter;
            }

            return ((start | size) & (uefi::page_size - 1)) != 0 ? uefi::unsupported : uefi::success;
        };

        std::map<std::string_view, handler> handlers{};

        handlers["GetMemoryAttributes"] = [this, check_range](call& c) {
            const auto start = c.arg(1);
            const auto end = start + c.arg(2);

            if (c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            if (const auto status = check_range(start, c.arg(2)); status != uefi::success)
            {
                return status;
            }

            std::optional<uint64_t> found{};

            for (auto address = start; address < end;)
            {
                const auto entry = this->find_page_entry(address);

                if (!entry)
                {
                    return uefi::no_mapping;
                }

                const auto attributes = attributes_of(entry->value) | entry->above;

                if (found.value_or(attributes) != attributes)
                {
                    return uefi::no_mapping;
                }

                found = attributes;
                address = (address & ~(span_of(entry->level) - 1)) + span_of(entry->level);
            }

            this->write<uint64_t>(c.arg(3), *found);

            return uefi::success;
        };

        const auto change = [this, check_range](const bool sets) {
            return [this, check_range, sets](call& c) {
                const auto attributes = c.arg(3);

                if (attributes == 0 || (attributes & ~every_attribute) != 0)
                {
                    return uefi::invalid_parameter;
                }

                const auto status = check_range(c.arg(1), c.arg(2));

                return status != uefi::success
                    ? status
                    : this->change_page_attributes(c.arg(1), c.arg(2), sets ? attributes : 0, sets ? 0 : attributes);
            };
        };

        handlers["SetMemoryAttributes"] = change(true);
        handlers["ClearMemoryAttributes"] = change(false);

        constexpr std::array<std::string_view, 3> names{
            "GetMemoryAttributes",
            "SetMemoryAttributes",
            "ClearMemoryAttributes",
        };

        const auto protocol = this->allocate_firmware(names.size() * sizeof(uint64_t));
        this->fill_table(protocol, 0, "MemoryAttribute", names, handlers);

        uint64_t handle{};
        this->install_protocol(handle, uefi::guids::memory_attribute, protocol);
    }
}
