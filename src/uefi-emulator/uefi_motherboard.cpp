#include "uefi_motherboard.hpp"

namespace sogen
{
    namespace reg = uefi::board;

    uefi_motherboard::uefi_motherboard(uefi_legacy_bus bus)
        : uefi_legacy_device(std::move(bus))
    {
    }

    std::string_view uefi_motherboard::name() const
    {
        return "the board's own ports";
    }

    std::vector<uefi_device::port_range> uefi_motherboard::ports() const
    {
        return {{reg::progress_port, 1}, {reg::control_port, 1}};
    }

    uefi::aml::code uefi_motherboard::namespace_entry() const
    {
        namespace aml = uefi::aml;
        constexpr auto page = static_cast<uint32_t>(uefi::page_size);
        const auto resources = aml::resources({
            aml::ports_at(reg::super_io_ports[0], 2),
            aml::ports_at(reg::super_io_ports[1], 2),
            aml::ports_at(reg::progress_port, 1),
            aml::ports_at(reg::control_port, 1),
            aml::ports_at(uefi::power::base, uefi::power::size),
            aml::memory_at(static_cast<uint32_t>(uefi::io_apic::address), page, true),
            aml::memory_at(static_cast<uint32_t>(uefi::apic::address), page, true),
            aml::memory_at(static_cast<uint32_t>(uefi::pci::configuration_memory),
                           static_cast<uint32_t>(uefi::pci::configuration_memory_size), true),
        });
        return aml::device("MBRD", aml::join({
                                       aml::named("_HID", aml::integer(aml::eisa_id("PNP0C02"))),
                                       aml::named("_UID", aml::integer(1)),
                                       aml::named("_CRS", resources),
                                   }));
    }

    template <typename Device>
    auto uefi_motherboard::parts(Device& device)
    {
        return std::tie(device.progress, device.control);
    }

    void uefi_motherboard::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, parts(*this));
    }

    void uefi_motherboard::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = parts(*this);
        uefi::archive::read(buffer, members);
    }

    uint8_t uefi_motherboard::read_byte(const uint16_t port)
    {
        return port == reg::progress_port ? this->progress : this->control;
    }

    void uefi_motherboard::write_byte(const uint16_t port, const uint8_t value)
    {
        if (port == reg::progress_port)
        {
            this->progress = value;
            return;
        }

        // The processor is reset when the bit rises. The gate keeps what is written and closes nothing: the processor has
        // no input for it any more.
        const auto rises = (value & ~this->control & reg::reset_processor) != 0;
        this->control = value & (reg::reset_processor | reg::address_line_20);
        if (rises)
        {
            this->bus.reset("through the control port of the chipset (port 0x92)");
        }
    }
}
