#pragma once

#include "../state/uefi_archive.hpp"
#include "uefi_legacy_device.hpp"

namespace sogen
{
    // What the board of a PC has at old ports besides its devices: the port at which a firmware shows how far it is,
    // which systems write to for the microsecond that takes, and the chipset's control port with the gate of address
    // line 20 and the reset of the processor. In the namespace it holds the ports and the memory no device may be
    // given.
    class uefi_motherboard final : public uefi_legacy_device
    {
      public:
        explicit uefi_motherboard(uefi_legacy_bus bus);

        std::string_view name() const override;
        std::vector<port_range> ports() const override;
        uefi::aml::code namespace_entry() const override;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

      protected:
        uint8_t read_byte(uint16_t port) override;
        void write_byte(uint16_t port, uint8_t value) override;

      private:
        uint8_t progress{};
        uint8_t control{uefi::board::address_line_20};

        template <typename Device>
        static auto parts(Device& device);
    };
}
