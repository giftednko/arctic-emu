#include "uefi_internal.hpp"

#include <algorithm>

// The places of an image that have addresses in them: put right when the image is loaded, and those of a runtime driver once more
// when the system gives the runtime services addresses of its own.

namespace sogen
{
    namespace
    {
        constexpr uint16_t relocation_none = 0;
        constexpr uint16_t relocation_high = 1;
        constexpr uint16_t relocation_low = 2;
        constexpr uint16_t relocation_highlow = 3;
        constexpr uint16_t relocation_dir64 = 10;

        size_t width_of(const uint16_t kind)
        {
            switch (kind)
            {
            case relocation_high:
            case relocation_low:
                return 2;
            case relocation_highlow:
                return 4;
            case relocation_dir64:
                return 8;
            default:
                throw uefi::damaged_image("A relocation is of a kind that x64 does not have");
            }
        }
    }

    std::vector<uefi_emulator::impl::relocation> uefi_emulator::impl::read_relocations(const uint64_t base, const uint64_t image_size,
                                                                                       const uint64_t table,
                                                                                       const uint64_t table_size) const
    {
        constexpr uint64_t block_header = 8;
        if (table + table_size > image_size)
        {
            throw uefi::damaged_image("The relocations are not in the image");
        }

        std::vector<relocation> places{};
        for (uint64_t offset = 0; offset + block_header <= table_size;)
        {
            const auto block = base + table + offset;
            const auto page = this->read<uint32_t>(block);
            const auto block_size = this->read<uint32_t>(block + 4);
            if (block_size < block_header || offset + block_size > table_size)
            {
                break;
            }

            for (auto entry = block_header; entry + sizeof(uint16_t) <= block_size; entry += sizeof(uint16_t))
            {
                const auto value = this->read<uint16_t>(block + entry);
                const auto kind = static_cast<uint16_t>(value >> 12);
                if (kind == relocation_none)
                {
                    continue;
                }
                const auto place = uint64_t{page} + (value & 0xFFF);
                if (place + width_of(kind) > image_size)
                {
                    throw uefi::damaged_image("A relocation is not in the image");
                }
                places.push_back({.address = base + place, .kind = kind});
            }
            offset += block_size;
        }
        return places;
    }

    uint64_t uefi_emulator::impl::read_relocated(const relocation& place) const
    {
        uint64_t value{};
        this->read_memory(place.address, &value, width_of(place.kind));
        return value;
    }

    void uefi_emulator::impl::relocate(std::vector<relocation>& places, const uint64_t delta)
    {
        for (const auto& place : places)
        {
            const auto value = this->read_relocated(place) + (place.kind == relocation_high ? delta >> 16 : delta);
            this->write_memory(place.address, &value, width_of(place.kind));
        }
        for (auto& place : places)
        {
            place.value = this->read_relocated(place);
        }
    }

    // As in EDK II, a place that no longer has what it had when the driver was loaded is the driver's own business.
    void uefi_emulator::impl::move_runtime_drivers()
    {
        const auto own = this->write_as_firmware();
        for (const auto& driver : this->images)
        {
            const auto moved = this->moved_address(driver->base);
            if (!moved)
            {
                continue;
            }
            std::erase_if(driver->relocations, [this](const relocation& place) { return this->read_relocated(place) != place.value; });
            this->relocate(driver->relocations, *moved - driver->base);
        }
    }
}
