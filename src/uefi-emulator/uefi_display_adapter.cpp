#include "uefi_display_adapter.hpp"
#include "uefi_archive.hpp"

#include <algorithm>

namespace sogen
{
    namespace
    {
        constexpr uint16_t bochs = 0x1234;
        constexpr uint16_t bochs_display = 0x1111;
        constexpr uint32_t first_register = 0x500;
        constexpr uint16_t interface_version = 0xB0C5;
        constexpr uint16_t is_enabled = 0x01;
        constexpr uint16_t is_linear = 0x40;
        constexpr uint16_t only_depth = 32;
        constexpr size_t memory_unit = 0x10000;
    }

    display_adapter::display_adapter(pci_connection machine, const std::span<uint8_t> memory, const uint32_t memory_address,
                                     const uint32_t registers_address, const std::array<uint8_t, 128>& description)
        : machine_(std::move(machine)),
          memory_(memory),
          memory_address_(memory_address),
          registers_address_(registers_address),
          description_(description)
    {
        this->registers_[index::identity] = interface_version;
        this->registers_[index::memory_size] = static_cast<uint16_t>(memory.size() / memory_unit);
    }

    void display_adapter::show(const uefi_display_size& size)
    {
        this->registers_[index::width] = static_cast<uint16_t>(size.width);
        this->registers_[index::height] = static_cast<uint16_t>(size.height);
        this->registers_[index::depth] = only_depth;
        this->registers_[index::enable] = is_enabled | is_linear;
        this->registers_[index::line_width] = static_cast<uint16_t>(size.width);
        this->registers_[index::line_count] = static_cast<uint16_t>(size.height);
        this->registers_[index::left] = 0;
        this->registers_[index::top] = 0;
    }

    std::optional<display_adapter::picture> display_adapter::shown() const
    {
        const auto& values = this->registers_;
        const picture result{
            .width = values[index::width],
            .height = values[index::height],
            .pixels_per_line = std::max(values[index::line_width], values[index::width]),
            .first_pixel = uint64_t{values[index::top]} * std::max(values[index::line_width], values[index::width]) + values[index::left],
        };
        const auto pixels = result.first_pixel + uint64_t{result.pixels_per_line} * result.height;
        const auto is_there = result.width != 0 && result.height != 0 && pixels * sizeof(uint32_t) <= this->memory_.size();
        return (values[index::enable] & is_enabled) != 0 && values[index::depth] == only_depth && is_there ? std::optional{result}
                                                                                                           : std::nullopt;
    }

    std::span<uint8_t> display_adapter::memory() const
    {
        return this->memory_;
    }

    std::string_view display_adapter::name() const
    {
        return "the display adapter";
    }

    std::optional<uefi_device::pci_identity> display_adapter::pci() const
    {
        // A display controller that is no VGA, for it has none of the old ports and none of the memory below 1 MiB.
        return pci_identity{
            .device = pci_device,
            .function = 0,
            .vendor = bochs,
            .id = bochs_display,
            .revision = 2,
            .base_class = 0x03,
            .subclass = 0x80,
            .interface = 0x00,
            .subsystem_vendor = bochs,
            .subsystem = bochs_display,
            .windows =
                {
                    {
                        .base_register = 0,
                        .size = static_cast<uint32_t>(this->memory_.size()),
                        .address = this->memory_address_,
                        .memory = this->memory_.data(),
                    },
                    {.base_register = 2, .size = registers_size, .address = this->registers_address_},
                },
        };
    }

    uint8_t display_adapter::read_byte(const uint32_t offset) const
    {
        if (offset < this->description_.size())
        {
            return this->description_[offset];
        }
        const auto number = (offset - first_register) / sizeof(uint16_t);
        return offset >= first_register && number < this->registers_.size()
                   ? static_cast<uint8_t>(this->registers_[number] >> (8 * (offset & 1)))
                   : uint8_t{0};
    }

    uint32_t display_adapter::read_window(size_t, const uint32_t offset, const size_t size)
    {
        uint32_t value{};
        for (uint32_t i = 0; i < size; ++i)
        {
            value |= uint32_t{this->read_byte(offset + i)} << (8 * i);
        }
        return value;
    }

    void display_adapter::write_window(size_t, const uint32_t offset, const size_t size, const uint32_t value)
    {
        const auto before = this->shown();
        for (uint32_t i = 0; i + 1 < size; i += sizeof(uint16_t))
        {
            const auto number = (offset + i - first_register) / sizeof(uint16_t);
            if (offset + i >= first_register && number > index::identity && number < index::memory_size && (offset & 1) == 0)
            {
                this->registers_[number] = static_cast<uint16_t>(value >> (8 * i));
            }
        }
        const auto now = this->shown();
        if (now && (!before || before->width != now->width || before->height != now->height))
        {
            this->machine_.log("the display adapter shows " + std::to_string(now->width) + " by " + std::to_string(now->height) +
                               " pixels");
        }
    }

    void display_adapter::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, this->registers_);
    }

    void display_adapter::deserialize(utils::buffer_deserializer& buffer)
    {
        uefi::archive::read(buffer, this->registers_);
    }
}
