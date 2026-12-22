#include "uefi_internal.hpp"

// The devices of the machine that keep to a file of their own (uefi_device.hpp).

namespace sogen
{
    namespace
    {
        bool overlap(const std::pair<uint64_t, uint64_t>& range, const uint64_t address, const uint64_t size)
        {
            return range.first < address + size && address < range.first + range.second;
        }
    }

    void uefi_emulator::impl::add_device(std::unique_ptr<uefi_device> device)
    {
        for (const auto& range : device->ports())
        {
            this->device_ports[range.first] = {range.count, device.get()};
        }
        this->devices.push_back(std::move(device));
    }

    std::pair<uefi_device*, uint16_t> uefi_emulator::impl::device_at(const uint16_t port) const
    {
        const auto behind = this->device_ports.upper_bound(port);
        if (behind == this->device_ports.begin())
        {
            return {};
        }
        const auto& [first, range] = *std::prev(behind);
        const auto offset = static_cast<uint16_t>(port - first);
        return offset < range.first ? std::pair{range.second, offset} : std::pair<uefi_device*, uint16_t>{};
    }

    void uefi_emulator::impl::map_registers(const uint64_t address, const uint64_t size, register_read read, register_write write)
    {
        std::erase_if(this->unanswered, [&](const auto& range) {
            const auto taken = overlap(range, address, size);
            if (taken)
            {
                this->memory.release_mmio(range.first, static_cast<size_t>(range.second));
            }
            return taken;
        });
        this->memory.allocate_mmio(address, static_cast<size_t>(size), std::move(read), std::move(write));
        this->register_ranges[address] = size;
    }

    void uefi_emulator::impl::unmap_registers(const uint64_t address)
    {
        const auto range = this->register_ranges.extract(address);
        this->memory.release_mmio(address, static_cast<size_t>(range.mapped()));
    }

    bool uefi_emulator::impl::leave_unanswered(const uint64_t address)
    {
        // The processor has 40 bits for an address (CPUID 8000_0008h).
        constexpr uint64_t highest = uint64_t{1} << 40;
        constexpr size_t most_ranges = 0x4000;
        if (address < this->ram_top || address >= highest || this->unanswered.size() >= most_ranges)
        {
            return false;
        }

        const auto is_free = [this](const uint64_t base, const uint64_t size) {
            const auto taken = [&](const auto& range) { return overlap(range, base, size); };
            return base >= this->ram_top && !overlap({this->frame_buffer, uefi::graphics::frame_buffer_size}, base, size) &&
                   std::ranges::none_of(this->register_ranges, taken) && std::ranges::none_of(this->unanswered, taken);
        };
        constexpr uint64_t megabyte = 0x100000;
        auto size = megabyte;
        if (!is_free(address & ~(size - 1), size))
        {
            size = uefi::page_size;
        }
        this->map_unanswered(address & ~(size - 1), size);
        return true;
    }

    void uefi_emulator::impl::map_unanswered(const uint64_t address, const uint64_t size)
    {
        this->memory.allocate_mmio(
            address, static_cast<size_t>(size), [](const uint64_t, void* data, const size_t length) { std::memset(data, 0xFF, length); },
            [](const uint64_t, const void*, const size_t) {});
        this->unanswered[address] = size;
    }

    void uefi_emulator::impl::add_devices()
    {
    }
}
