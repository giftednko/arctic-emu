#pragma once

#include "uefi_acpi.hpp"

#include <utils/serialization.hpp>

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace sogen
{
    // A device of the machine that keeps to a file of its own: the ports it answers at, what it does as time passes, and
    // what the firmware's tables say of it. One that answers in memory or on the PCI bus arranges that when it is made.
    class uefi_device
    {
      public:
        struct port_range
        {
            uint16_t first{};
            uint16_t count{};
        };

        uefi_device() = default;
        virtual ~uefi_device() = default;

        uefi_device(const uefi_device&) = delete;
        uefi_device& operator=(const uefi_device&) = delete;

        // As the log names it: "the clock".
        virtual std::string_view name() const = 0;

        virtual std::vector<port_range> ports() const
        {
            return {};
        }

        // An access of 1, 2 or 4 bytes at one of the ports.
        virtual uint32_t read_port(uint16_t /*port*/, const size_t size)
        {
            return static_cast<uint32_t>(~uint64_t{0} >> (64 - 8 * size));
        }

        virtual void write_port(uint16_t /*port*/, size_t /*size*/, uint32_t /*value*/)
        {
        }

        // When the device does something by itself next, in nanoseconds of the machine's time.
        virtual std::optional<uint64_t> next_event() const
        {
            return std::nullopt;
        }

        // The machine's time has come to `now`.
        virtual void service(uint64_t /*now*/)
        {
        }

        // The device in the ACPI namespace, below the PCI bus.
        virtual uefi::aml::code namespace_entry() const
        {
            return {};
        }

        // The description tables the device adds to the firmware's. The firmware seals them.
        virtual std::vector<uefi::acpi::table> description_tables() const
        {
            return {};
        }

        // All the device remembers, for a machine that is written to a file and goes on from it later.
        virtual void serialize(utils::buffer_serializer& buffer) const = 0;
        virtual void deserialize(utils::buffer_deserializer& buffer) = 0;
    };
}
