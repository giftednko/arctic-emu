#pragma once

#include "uefi_acpi.hpp"

#include <utils/serialization.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sogen
{
    // What a device on the PCI bus has of the machine. The memory is there for it as long as its function may master the bus,
    // and what it asks for beyond the machine's memory fails.
    struct pci_connection
    {
        std::function<bool(uint64_t address, std::span<uint8_t> data)> read_memory{};
        std::function<bool(uint64_t address, std::span<const uint8_t> data)> write_memory{};
        std::function<void(bool held)> set_interrupt{};
        // The machine's time in nanoseconds.
        std::function<uint64_t()> now{};
        std::function<void(const std::string& text)> log{};
    };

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

        // Registers, or memory, behind one of the six base address registers of a function of the PCI bus.
        struct pci_window
        {
            size_t base_register{};
            // A power of two.
            uint32_t size{};
            bool of_ports{};
            // Where the firmware puts them.
            uint32_t address{};
            // The host's memory behind the window, which the processor then reaches without the device, or nothing for registers.
            uint8_t* memory{};
        };

        struct pci_identity
        {
            uint8_t device{};
            uint8_t function{};
            uint16_t vendor{};
            uint16_t id{};
            uint8_t revision{};
            uint8_t base_class{};
            uint8_t subclass{};
            uint8_t interface{};
            uint16_t subsystem_vendor{};
            uint16_t subsystem{};
            // The line of the I/O APIC the board leads the function's interrupt pin A to.
            uint8_t interrupt_line{};
            std::vector<pci_window> windows{};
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
        virtual uint32_t read_port(uint16_t /*port*/, size_t size)
        {
            return static_cast<uint32_t>(~uint64_t{0} >> (64 - 8 * size));
        }

        virtual void write_port(uint16_t /*port*/, size_t /*size*/, uint32_t /*value*/)
        {
        }

        // What the device is on the PCI bus, if it is there: the machine keeps its configuration space, has its windows answer
        // where a program puts them, and leads its interrupt pin (pci_connection).
        virtual std::optional<pci_identity> pci() const
        {
            return std::nullopt;
        }

        // An access of 1, 2 or 4 bytes in one of its windows.
        virtual uint32_t read_window(size_t /*window*/, uint32_t /*offset*/, const size_t size)
        {
            return static_cast<uint32_t>(~uint64_t{0} >> (64 - 8 * size));
        }

        virtual void write_window(size_t /*window*/, uint32_t /*offset*/, size_t /*size*/, uint32_t /*value*/)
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
