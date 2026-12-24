#include "../uefi_internal.hpp"

#include <algorithm>
#include <ranges>

// The tables the firmware keeps up to date while the boot services are there: what a system may do with the memory of
// the runtime services (EFI_MEMORY_ATTRIBUTES_TABLE), and where a debugger finds the system table and the images
// (UEFI 2.10, 4.6.4 and 18.4).

namespace sogen
{
    namespace
    {
        struct attributed_range
        {
            uint64_t start{};
            uint64_t end{};
            uefi::memory_type type{};
            uint64_t attributes{};
        };

        void put_range(std::vector<attributed_range>& ranges, const attributed_range& range)
        {
            if (range.start >= range.end)
            {
                return;
            }

            if (!ranges.empty() && ranges.back().end == range.start && ranges.back().type == range.type
                && ranges.back().attributes == range.attributes)
            {
                ranges.back().end = range.end;
                return;
            }

            ranges.push_back(range);
        }

        // The code of an image is not written and the rest of it not executed, where no page has both.
        void put_ranges_of(
            std::vector<attributed_range>& ranges,
            const uefi_emulator::impl::image& target,
            const uefi::memory_type type
        )
        {
            const auto whole = attributed_range{.start = target.base, .end = target.base + target.size, .type = type};

            const auto is_aligned = [](const uefi_emulator::impl::image_section& section) {
                return section.rva % uefi::page_size == 0;
            };

            if (target.sections.empty() || !std::ranges::all_of(target.sections, is_aligned))
            {
                put_range(ranges, whole);
                return;
            }

            auto sections = target.sections;
            std::ranges::sort(sections, {}, &uefi_emulator::impl::image_section::rva);

            auto part = whole;
            part.attributes = uefi::memory_xp;

            for (const auto& section : sections)
            {
                part.end = target.base + section.rva;
                put_range(ranges, part);
                part.start = part.end;
                part.attributes = section.executable ? uefi::memory_ro : uefi::memory_xp;
            }

            part.end = whole.end;
            put_range(ranges, part);
        }
    }

    void uefi_emulator::impl::keep_system_tables()
    {
        if (this->exited_boot_services)
        {
            return;
        }

        if (std::exchange(this->images_changed, false))
        {
            this->describe_images();
        }

        if (std::exchange(this->runtime_memory_changed, false))
        {
            this->describe_runtime_memory();
        }
    }

    bool uefi_emulator::impl::make_room(table_room& room, const uefi::guid& id, const uint64_t size)
    {
        if (size <= room.size)
        {
            return true;
        }

        const auto larger = std::max(size, room.size * 2);
        const auto address = this->try_allocate_firmware(larger);

        if (address == 0 || !this->set_configuration_table(id, address))
        {
            return false;
        }

        this->free_pool(room.address);
        room = {.address = address, .size = larger};

        return true;
    }

    void uefi_emulator::impl::describe_runtime_memory()
    {
        namespace table = uefi::memory_attributes_table;

        // The table's own place among the configuration tables is memory of the runtime services, so it is taken first.
        constexpr uint64_t some_entries = 32;

        if (!this->make_room(
                this->attributes_table, uefi::guids::memory_attributes_table, table::size_for(some_entries)
            ))
        {
            return;
        }

        std::vector<attributed_range> ranges{};

        for (const auto& [start, region] : this->regions)
        {
            const auto end = start + region.pages * uefi::page_size;

            if (region.type == uefi::runtime_services_data)
            {
                put_range(ranges, {.start = start, .end = end, .type = region.type, .attributes = uefi::memory_xp});
            }

            if (region.type != uefi::runtime_services_code)
            {
                continue;
            }

            const auto in_image = std::ranges::find_if(this->images, [&](const auto& loaded) {
                return loaded->base == start;
            });

            if (in_image != this->images.end() && (*in_image)->size == end - start)
            {
                put_ranges_of(ranges, **in_image, region.type);
                continue;
            }

            const auto has_services = start <= this->return_stub && this->return_stub < end;

            put_range(
                ranges,
                {.start = start, .end = end, .type = region.type, .attributes = has_services ? uefi::memory_ro : 0}
            );
        }

        const auto own = this->write_as_firmware();

        if (!this->make_room(
                this->attributes_table, uefi::guids::memory_attributes_table, table::size_for(ranges.size())
            ))
        {
            return;
        }

        auto place = this->attributes_table.address;
        this->write<uint32_t>(place + table::version, table::version_value);
        this->write<uint32_t>(place + table::number_of_entries, static_cast<uint32_t>(ranges.size()));

        this->write<uint32_t>(
            place + table::descriptor_size, static_cast<uint32_t>(uefi::memory_descriptor::reported_size)
        );

        place += table::first_entry;

        for (const auto& range : ranges)
        {
            this->write<uint32_t>(place + uefi::memory_descriptor::type, static_cast<uint32_t>(range.type));
            this->write<uint64_t>(place + uefi::memory_descriptor::physical_start, range.start);

            this->write<uint64_t>(
                place + uefi::memory_descriptor::number_of_pages, (range.end - range.start) / uefi::page_size
            );

            this->write<uint64_t>(place + uefi::memory_descriptor::attribute, range.attributes | uefi::memory_runtime);

            place += uefi::memory_descriptor::reported_size;
        }
    }

    void uefi_emulator::impl::build_debug_tables()
    {
        namespace pointer = uefi::system_table_pointer;

        for (auto place = (this->ram_top - 1) & ~(pointer::alignment - 1); place != 0; place -= pointer::alignment)
        {
            if (this->allocate_pages(uefi::boot_services_data, 1, uefi::allocate_address, place) == 0)
            {
                continue;
            }

            this->write<uint64_t>(place + pointer::signature, uefi::system_table::signature);
            this->write<uint64_t>(place + pointer::system_table, this->system_table);

            std::array<std::byte, pointer::size> bytes{};
            this->emu.read_memory(place, bytes.data(), bytes.size());
            this->write<uint32_t>(place + pointer::crc32, uefi::crc32(bytes));
            break;
        }

        this->image_table = this->allocate_firmware(uefi::debug_images::size);
        this->set_configuration_table(uefi::guids::debug_image_info_table, this->image_table);
        this->images_changed = true;
        this->runtime_memory_changed = true;
    }

    void uefi_emulator::impl::describe_images()
    {
        namespace table = uefi::debug_images;

        const auto count = this->images.size();

        if (count > this->image_table_room)
        {
            const auto room = std::max<uint64_t>(count, this->image_table_room * 2);
            const auto place = this->try_allocate_firmware(room * (sizeof(uint64_t) + table::entry_size));

            if (place == 0)
            {
                return;
            }

            this->free_pool(this->read<uint64_t>(this->image_table + table::entries));
            this->write<uint64_t>(this->image_table + table::entries, place);
            this->image_table_room = room;
        }

        const auto own = this->write_as_firmware();
        const auto entries = this->read<uint64_t>(this->image_table + table::entries);
        const auto first = entries + this->image_table_room * sizeof(uint64_t);

        for (size_t i = 0; i < count; ++i)
        {
            const auto entry = first + i * table::entry_size;
            this->write<uint64_t>(entries + i * sizeof(uint64_t), entry);
            this->write<uint32_t>(entry + table::type, table::normal_image);
            this->write<uint64_t>(entry + table::loaded_image, this->images[i]->loaded_image);
            this->write<uint64_t>(entry + table::handle, this->images[i]->handle);
        }

        this->write<uint32_t>(this->image_table + table::update_status, table::modified);
        this->write<uint32_t>(this->image_table + table::count, static_cast<uint32_t>(count));
    }
}
