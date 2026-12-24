#include "uefi_legacy_device.hpp"

#include <algorithm>

namespace sogen
{
    uefi_legacy_device::uefi_legacy_device(uefi_legacy_bus bus)
        : bus(std::move(bus))
    {
    }

    bool uefi_legacy_device::answers_at(const uint32_t port) const
    {
        return std::ranges::any_of(this->ports(), [port](const port_range& range) {
            return port >= range.first && port - range.first < range.count;
        });
    }

    uint32_t uefi_legacy_device::read_port(const uint16_t port, const size_t size)
    {
        uint32_t value{};

        for (uint32_t i = 0; i < size; ++i)
        {
            const auto byte = this->answers_at(uint32_t{port} + i) ? this->read_byte(static_cast<uint16_t>(port + i))
                                                                   : uint8_t{0xFF};

            value |= uint32_t{byte} << (8 * i);
        }

        return value;
    }

    void uefi_legacy_device::write_port(const uint16_t port, const size_t size, const uint32_t value)
    {
        for (uint32_t i = 0; i < size; ++i)
        {
            if (this->answers_at(uint32_t{port} + i))
            {
                this->write_byte(static_cast<uint16_t>(port + i), static_cast<uint8_t>(value >> (8 * i)));
            }
        }
    }

    namespace
    {
        constexpr uint64_t second = 1'000'000'000;
    }

    uint64_t ticks_at(const uint64_t nanoseconds, const uint64_t frequency)
    {
        return nanoseconds / second * frequency + nanoseconds % second * frequency / second;
    }

    uint64_t time_of_tick(const uint64_t tick, const uint64_t frequency)
    {
        return tick / frequency * second + (tick % frequency * second + frequency - 1) / frequency;
    }
}
