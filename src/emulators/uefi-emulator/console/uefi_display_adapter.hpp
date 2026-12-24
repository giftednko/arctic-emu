#pragma once

#include "../devices/uefi_device.hpp"
#include "../uefi_emulator.hpp"

#include <array>

namespace sogen
{
    // The adapter of the machine's display: memory for the picture behind its first base address register, and behind
    // its third the registers of Bochs' display interface and what the display tells of itself, as QEMU's bochs-display
    // has them (docs/specs/standard-vga.rst). The firmware sets it up for its own modes, and a system with a driver for
    // it for any other.
    class display_adapter : public uefi_device
    {
      public:
        static constexpr uint8_t pci_device = 2;
        static constexpr uint32_t registers_size = 0x1000;

        // A part of the memory that is shown, in pixels of 32 bits.
        struct picture
        {
            uint32_t width{};
            uint32_t height{};
            uint32_t pixels_per_line{};
            uint64_t first_pixel{};
        };

        display_adapter(
            pci_connection machine,
            std::span<uint8_t> memory,
            uint32_t memory_address,
            uint32_t registers_address,
            const std::array<uint8_t, 128>& description
        );

        void show(const uefi_display_size& size);

        // Nothing when the adapter is off, or was told to show what it does not have.
        std::optional<picture> shown() const;
        std::span<uint8_t> memory() const;

        std::string_view name() const override;
        std::optional<pci_identity> pci() const override;
        uint32_t read_window(size_t window, uint32_t offset, size_t size) override;
        void write_window(size_t window, uint32_t offset, size_t size, uint32_t value) override;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

      private:
        enum index : size_t
        {
            identity,
            width,
            height,
            depth,
            enable,
            bank,
            line_width,
            line_count,
            left,
            top,
            memory_size,
            registers,
        };

        pci_connection machine_;
        std::span<uint8_t> memory_;
        uint32_t memory_address_;
        uint32_t registers_address_;
        std::array<uint8_t, 128> description_;
        std::array<uint16_t, index::registers> registers_{};

        uint8_t read_byte(uint32_t offset) const;
    };
}
