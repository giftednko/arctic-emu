#include "uefi_internal.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <numeric>
#include <span>
#include <vector>

// The description of the machine a firmware hands to the system it boots: the ACPI tables, found through the
// configuration table. The machine here is one processor and memory, with the interrupt hardware of a PC, of
// ACPI's fixed hardware the power management registers and their timer, a PCI bus with a disk controller, and the
// keyboard controller with a keyboard and a mouse.

namespace sogen
{
    namespace
    {
        using table = std::vector<uint8_t>;

        template <typename T>
        void put(table& bytes, const size_t offset, const T value)
        {
            std::memcpy(bytes.data() + offset, &value, sizeof(value));
        }

        void put_text(table& bytes, const size_t offset, const std::string_view text)
        {
            std::memcpy(bytes.data() + offset, text.data(), text.size());
        }

        // The byte that makes the bytes add up to zero.
        uint8_t checksum_of(const std::span<const uint8_t> bytes)
        {
            return static_cast<uint8_t>(0U - std::accumulate(bytes.begin(), bytes.end(), 0U));
        }

        table description_table(const std::string_view signature, const size_t length, const uint8_t revision)
        {
            table bytes(length);
            put_text(bytes, uefi::acpi::header::signature, signature);
            put(bytes, uefi::acpi::header::length, static_cast<uint32_t>(length));
            bytes[uefi::acpi::header::revision] = revision;
            put_text(bytes, uefi::acpi::header::oem_id, uefi::acpi::oem_id);
            put_text(bytes, uefi::acpi::header::oem_table_id, uefi::acpi::oem_table_id);
            put(bytes, uefi::acpi::header::oem_revision, uint32_t{1});
            put_text(bytes, uefi::acpi::header::creator_id, uefi::acpi::creator_id);
            put(bytes, uefi::acpi::header::creator_revision, uint32_t{1});
            return bytes;
        }

        // ACPI's machine language (ACPI 6.5, 20.2), as far as the namespace of this machine needs it.
        namespace aml
        {
            using code = std::vector<uint8_t>;

            code join(const std::initializer_list<code> parts)
            {
                code all{};
                for (const auto& part : parts)
                {
                    all.insert(all.end(), part.begin(), part.end());
                }
                return all;
            }

            // A name of four characters, filled up with underscores, behind the root's backslash where it has one.
            code name(std::string_view text)
            {
                code result{};
                if (!text.empty() && text.front() == '\\')
                {
                    result.push_back('\\');
                    text.remove_prefix(1);
                }
                for (size_t i = 0; i < 4; ++i)
                {
                    result.push_back(i < text.size() ? static_cast<uint8_t>(text[i]) : uint8_t{'_'});
                }
                return result;
            }

            code integer(const uint64_t value)
            {
                const auto sized = [value](const uint8_t prefix, const size_t size) {
                    code result{prefix};
                    for (size_t i = 0; i < size; ++i)
                    {
                        result.push_back(static_cast<uint8_t>(value >> (8 * i)));
                    }
                    return result;
                };
                if (value <= 1)
                {
                    return {static_cast<uint8_t>(value)};
                }
                if (value <= 0xFF)
                {
                    return sized(0x0A, 1);
                }
                if (value <= 0xFFFF)
                {
                    return sized(0x0B, 2);
                }
                return value <= 0xFFFFFFFF ? sized(0x0C, 4) : sized(0x0E, 8);
            }

            // An operation that says in front of what it holds how long it is, the length's own bytes counted.
            code block(const std::initializer_list<uint8_t> operation, const code& body)
            {
                code result{operation};
                if (body.size() + 1 < 0x40)
                {
                    result.push_back(static_cast<uint8_t>(body.size() + 1));
                }
                else if (body.size() + 2 < 0x1000)
                {
                    const auto length = body.size() + 2;
                    result.push_back(static_cast<uint8_t>(0x40 | (length & 0xF)));
                    result.push_back(static_cast<uint8_t>(length >> 4));
                }
                else
                {
                    const auto length = body.size() + 3;
                    result.push_back(static_cast<uint8_t>(0x80 | (length & 0xF)));
                    result.push_back(static_cast<uint8_t>(length >> 4));
                    result.push_back(static_cast<uint8_t>(length >> 12));
                }
                result.insert(result.end(), body.begin(), body.end());
                return result;
            }

            code named(const std::string_view text, const code& value)
            {
                return join({{0x08}, name(text), value});
            }

            code buffer(const code& data)
            {
                return block({0x11}, join({integer(data.size()), data}));
            }

            code package(const std::initializer_list<code> elements)
            {
                return block({0x12}, join({{static_cast<uint8_t>(elements.size())}, join(elements)}));
            }

            code scope(const std::string_view text, const code& body)
            {
                return block({0x10}, join({name(text), body}));
            }

            code device(const std::string_view text, const code& body)
            {
                return block({0x5B, 0x82}, join({name(text), body}));
            }

            // The compressed form of an identifier of three letters and four hexadecimal digits.
            uint32_t eisa_id(const std::string_view id)
            {
                const auto letter = [id](const size_t i) { return static_cast<uint32_t>(id[i] - 0x40); };
                const auto digit = [id](const size_t i) { return static_cast<uint32_t>(id[i] <= '9' ? id[i] - '0' : id[i] - 'A' + 10); };
                return ((letter(0) << 2) | (letter(1) >> 3)) | ((((letter(1) & 7) << 5) | letter(2)) << 8) |
                       (((digit(3) << 4) | digit(4)) << 16) | (((digit(5) << 4) | digit(6)) << 24);
            }

            // The resources of a bus (ACPI 6.5, 6.4.3): a range of an address space of 16 bits - of bus numbers or
            // of ports - and one of memory of 32 bits, each with its length, that the bus hands on to its devices.
            code word_range(const uint8_t kind, const uint8_t kind_flags, const uint16_t first, const uint16_t last)
            {
                code result{0x88, 0x0D, 0x00, kind, 0x0C, kind_flags, 0, 0};
                for (const auto value : {first, last, uint16_t{0}, static_cast<uint16_t>(last - first + 1)})
                {
                    result.push_back(static_cast<uint8_t>(value));
                    result.push_back(static_cast<uint8_t>(value >> 8));
                }
                return result;
            }

            code memory_range(const uint32_t first, const uint32_t last)
            {
                code result{0x87, 0x17, 0x00, 0x00, 0x0C, 0x01};
                for (const auto value : {uint32_t{0}, first, last, uint32_t{0}, last - first + 1})
                {
                    for (size_t i = 0; i < sizeof(value); ++i)
                    {
                        result.push_back(static_cast<uint8_t>(value >> (8 * i)));
                    }
                }
                return result;
            }
        }

        void seal(table& bytes)
        {
            bytes[uefi::acpi::header::checksum] = 0;
            bytes[uefi::acpi::header::checksum] = checksum_of(bytes);
        }
    }

    void uefi_emulator::impl::set_configuration_table(const uefi::guid& id, const uint64_t address)
    {
        std::vector<std::pair<uefi::guid, uint64_t>> tables{};
        for (uint64_t i = 0; i < this->configuration_table_count; ++i)
        {
            const auto entry = this->configuration_tables + i * uefi::configuration_table::size;
            tables.emplace_back(this->read<uefi::guid>(entry), this->read<uint64_t>(entry + uefi::configuration_table::vendor_table));
        }

        const auto existing = std::ranges::find_if(tables, [&](const auto& entry) { return entry.first == id; });
        if (address == 0)
        {
            if (existing == tables.end())
            {
                return;
            }
            tables.erase(existing);
        }
        else if (existing != tables.end())
        {
            existing->second = address;
        }
        else
        {
            tables.emplace_back(id, address);
        }

        this->configuration_tables =
            tables.empty() ? 0 : this->allocate_firmware(tables.size() * uefi::configuration_table::size, uefi::runtime_services_data);
        this->configuration_table_count = tables.size();
        for (size_t i = 0; i < tables.size(); ++i)
        {
            const auto entry = this->configuration_tables + i * uefi::configuration_table::size;
            this->write(entry, tables[i].first);
            this->write<uint64_t>(entry + uefi::configuration_table::vendor_table, tables[i].second);
        }
        this->write<uint64_t>(this->system_table + uefi::system_table::number_of_table_entries, tables.size());
        this->write<uint64_t>(this->system_table + uefi::system_table::configuration_table, this->configuration_tables);
        this->update_crc(this->system_table);
    }

    bool uefi_emulator::impl::has_configuration_table(const uefi::guid& id) const
    {
        for (uint64_t i = 0; i < this->configuration_table_count; ++i)
        {
            if (this->read<uefi::guid>(this->configuration_tables + i * uefi::configuration_table::size) == id)
            {
                return true;
            }
        }
        return false;
    }

    void uefi_emulator::impl::build_platform_tables()
    {
        namespace acpi = uefi::acpi;

        // The firmware's control structure is the one table a system writes to, and it stays where it is for good.
        const auto facs_address = this->allocate_pages(uefi::acpi_memory_nvs, 1);
        table facs(acpi::facs::size);
        put_text(facs, acpi::facs::signature, "FACS");
        put(facs, acpi::facs::length, static_cast<uint32_t>(acpi::facs::size));
        facs[acpi::facs::version] = acpi::facs::current_version;

        // The namespace: the PCI bus under the system bus, with what it hands its devices - the bus numbers, the
        // ports but for the two of the configuration space, which are its own, and the memory behind the machine's -
        // and with the way of the SATA controller's interrupt pin to its line of the I/O APIC.
        constexpr uint8_t bus_numbers = 2;
        constexpr uint8_t ports = 1;
        constexpr uint8_t whole_range = 3;
        const auto resources = aml::join({
            aml::word_range(bus_numbers, 0, 0, 0xFF),
            {0x47, 0x01, 0xF8, 0x0C, 0xF8, 0x0C, 0x01, 0x08},
            aml::word_range(ports, whole_range, 0, uefi::pci::address_port - 1),
            aml::word_range(ports, whole_range, uefi::pci::data_port + 4, 0xFFFF),
            aml::memory_range(static_cast<uint32_t>(this->pci_memory_base), static_cast<uint32_t>(uefi::pci::memory_window_top)),
            {0x79, 0x00},
        });
        const auto routing = aml::package({aml::package({
            aml::integer((uint64_t{uefi::pci::storage_device} << 16) | 0xFFFF),
            aml::integer(0),
            aml::integer(0),
            aml::integer(uefi::pci::storage_interrupt_line),
        })});
        // Below the bus the two devices of the keyboard controller, as a PC names them: the keyboard with the
        // controller's two ports and its line, and the mouse with a line of its own (ACPI 6.5, 6.4.2: a port
        // descriptor that decodes 16 bits, and an interrupt descriptor without flags, an edge that is high).
        const auto port_of = [](const uint16_t port) {
            return aml::code{0x47,
                             0x01,
                             static_cast<uint8_t>(port),
                             static_cast<uint8_t>(port >> 8),
                             static_cast<uint8_t>(port),
                             static_cast<uint8_t>(port >> 8),
                             0x01,
                             0x01};
        };
        const auto line_of = [](const uint32_t line) {
            const auto lines = uint32_t{1} << line;
            return aml::code{0x22, static_cast<uint8_t>(lines), static_cast<uint8_t>(lines >> 8)};
        };
        const aml::code end_of_resources{0x79, 0x00};
        const auto keyboard = aml::device(
            "KBD", aml::join({
                       aml::named("_HID", aml::integer(aml::eisa_id("PNP0303"))),
                       aml::named("_CRS", aml::buffer(aml::join({port_of(uefi::input::data_port), port_of(uefi::input::command_port),
                                                                 line_of(uefi::input::keyboard_line), end_of_resources}))),
                   }));
        const auto mouse =
            aml::device("MOU", aml::join({
                                   aml::named("_HID", aml::integer(aml::eisa_id("PNP0F13"))),
                                   aml::named("_CRS", aml::buffer(aml::join({line_of(uefi::input::mouse_line), end_of_resources}))),
                               }));
        const auto space = aml::scope("\\_SB", aml::device("PCI0", aml::join({
                                                                       aml::named("_HID", aml::integer(aml::eisa_id("PNP0A03"))),
                                                                       aml::named("_UID", aml::integer(0)),
                                                                       aml::named("_BBN", aml::integer(0)),
                                                                       aml::named("_CRS", aml::buffer(resources)),
                                                                       aml::named("_PRT", routing),
                                                                       keyboard,
                                                                       mouse,
                                                                   })));
        // And the one state of sleep the machine has: S5, off, by the type a system writes to the control register
        // for it.
        const auto definitions = aml::join({
            space,
            aml::named("\\_S5", aml::package({aml::integer(uefi::power::off_type), aml::integer(uefi::power::off_type), aml::integer(0),
                                              aml::integer(0)})),
        });
        auto differentiated = description_table("DSDT", acpi::header::size + definitions.size(), acpi::definition_block_revision);
        std::ranges::copy(definitions, differentiated.begin() + static_cast<std::ptrdiff_t>(acpi::header::size));

        auto processors = description_table(
            "APIC", acpi::madt::size + acpi::madt::local_apic::size + acpi::madt::io_apic::size + acpi::madt::interrupt_override::size,
            acpi::madt::revision);
        put(processors, acpi::madt::local_apic_address, static_cast<uint32_t>(uefi::apic::address));
        const auto processor = acpi::madt::size;
        processors[processor + acpi::madt::local_apic::type] = acpi::madt::local_apic::type_value;
        processors[processor + acpi::madt::local_apic::length] = static_cast<uint8_t>(acpi::madt::local_apic::size);
        put(processors, processor + acpi::madt::local_apic::flags, acpi::madt::local_apic::enabled);
        const auto controller = processor + acpi::madt::local_apic::size;
        processors[controller + acpi::madt::io_apic::type] = acpi::madt::io_apic::type_value;
        processors[controller + acpi::madt::io_apic::length] = static_cast<uint8_t>(acpi::madt::io_apic::size);
        processors[controller + acpi::madt::io_apic::id] = uefi::io_apic::the_id;
        put(processors, controller + acpi::madt::io_apic::address, static_cast<uint32_t>(uefi::io_apic::address));
        // ACPI's interrupt is a level on its line, where the lines of the PC's old controller are edges.
        const auto level = controller + acpi::madt::io_apic::size;
        processors[level + acpi::madt::interrupt_override::type] = acpi::madt::interrupt_override::type_value;
        processors[level + acpi::madt::interrupt_override::length] = static_cast<uint8_t>(acpi::madt::interrupt_override::size);
        processors[level + acpi::madt::interrupt_override::source] = static_cast<uint8_t>(uefi::power::interrupt_line);
        put(processors, level + acpi::madt::interrupt_override::interrupt, uefi::power::interrupt_line);
        put(processors, level + acpi::madt::interrupt_override::flags, acpi::madt::interrupt_override::level_active_high);

        auto event_timer = description_table("HPET", acpi::hpet::size, acpi::hpet::revision);
        put(event_timer, acpi::hpet::block_id, static_cast<uint32_t>(uefi::hpet::capabilities_value));
        event_timer[acpi::hpet::register_bits] = 64;
        put(event_timer, acpi::hpet::address, uefi::hpet::address);
        put(event_timer, acpi::hpet::minimum_tick, uint16_t{0x80});

        auto fixed = description_table("FACP", acpi::fadt::size, acpi::fadt::revision);
        fixed[acpi::fadt::minor_version] = acpi::fadt::minor_revision;
        put(fixed, acpi::fadt::iapc_boot_arch,
            static_cast<uint16_t>(acpi::fadt::keyboard_controller | acpi::fadt::vga_not_present | acpi::fadt::msi_not_supported |
                                  acpi::fadt::cmos_rtc_not_present));
        put(fixed, acpi::fadt::flags,
            acpi::fadt::wbinvd | acpi::fadt::proc_c1 | acpi::fadt::no_sleep_button | acpi::fadt::timer_of_32_bits |
                acpi::fadt::reset_register_supported);
        fixed[acpi::fadt::reset_register + acpi::generic_address::space] = acpi::generic_address::ports;
        fixed[acpi::fadt::reset_register + acpi::generic_address::bit_width] = 8;
        fixed[acpi::fadt::reset_register + acpi::generic_address::access_size] = acpi::generic_address::bytes;
        put(fixed, acpi::fadt::reset_register + acpi::generic_address::address, uint64_t{uefi::power::reset_port});
        fixed[acpi::fadt::reset_value] = uefi::power::reset_value;
        put(fixed, acpi::fadt::sci_interrupt, static_cast<uint16_t>(uefi::power::interrupt_line));
        // A block of the power management registers is named twice, as a port and as a generic address.
        const auto block = [&fixed](const uint64_t port_field, const uint64_t length_field, const uint64_t generic, const uint16_t offset,
                                    const uint8_t length, const uint8_t access) {
            const auto port = static_cast<uint32_t>(uefi::power::base + offset);
            put(fixed, port_field, port);
            fixed[length_field] = length;
            fixed[generic + acpi::generic_address::space] = acpi::generic_address::ports;
            fixed[generic + acpi::generic_address::bit_width] = static_cast<uint8_t>(length * 8);
            fixed[generic + acpi::generic_address::access_size] = access;
            put(fixed, generic + acpi::generic_address::address, uint64_t{port});
        };
        block(acpi::fadt::pm1a_event_block, acpi::fadt::pm1_event_length, acpi::fadt::x_pm1a_event_block, uefi::power::status, 4,
              acpi::generic_address::words);
        block(acpi::fadt::pm1a_control_block, acpi::fadt::pm1_control_length, acpi::fadt::x_pm1a_control_block, uefi::power::control, 2,
              acpi::generic_address::words);
        block(acpi::fadt::pm_timer_block, acpi::fadt::pm_timer_length, acpi::fadt::x_pm_timer_block, uefi::power::timer, 4,
              acpi::generic_address::double_words);

        auto extended = description_table("XSDT", acpi::header::size + 3 * sizeof(uint64_t), 1);
        auto root = description_table("RSDT", acpi::header::size + 3 * sizeof(uint32_t), 1);
        table pointer(acpi::rsdp::size);

        // The tables stand one behind the other in memory the system may take back once it has read them.
        const std::array<table*, 7> order{&pointer, &extended, &root, &fixed, &processors, &event_timer, &differentiated};
        std::array<uint64_t, 7> addresses{};
        uint64_t total{};
        for (size_t i = 0; i < order.size(); ++i)
        {
            addresses[i] = total;
            total += (order[i]->size() + 15) & ~size_t{15};
        }

        const auto base = this->allocate_pages(uefi::acpi_reclaim_memory, (total + uefi::page_size - 1) / uefi::page_size);
        for (auto& address : addresses)
        {
            address += base;
        }
        const auto [pointer_address, extended_address, root_address, fixed_address, processors_address, event_timer_address,
                    differentiated_address] = addresses;

        put(fixed, acpi::fadt::firmware_ctrl, static_cast<uint32_t>(facs_address));
        put(fixed, acpi::fadt::dsdt, static_cast<uint32_t>(differentiated_address));
        put(fixed, acpi::fadt::x_dsdt, differentiated_address);

        put(extended, acpi::header::size, fixed_address);
        put(extended, acpi::header::size + sizeof(uint64_t), processors_address);
        put(extended, acpi::header::size + 2 * sizeof(uint64_t), event_timer_address);
        put(root, acpi::header::size, static_cast<uint32_t>(fixed_address));
        put(root, acpi::header::size + sizeof(uint32_t), static_cast<uint32_t>(processors_address));
        put(root, acpi::header::size + 2 * sizeof(uint32_t), static_cast<uint32_t>(event_timer_address));

        put_text(pointer, acpi::rsdp::signature, "RSD PTR ");
        put_text(pointer, acpi::rsdp::oem_id, acpi::oem_id);
        pointer[acpi::rsdp::revision] = acpi::rsdp::current_revision;
        put(pointer, acpi::rsdp::rsdt_address, static_cast<uint32_t>(root_address));
        put(pointer, acpi::rsdp::length, static_cast<uint32_t>(acpi::rsdp::size));
        put(pointer, acpi::rsdp::xsdt_address, extended_address);
        pointer[acpi::rsdp::checksum] = checksum_of(std::span{pointer}.first(acpi::rsdp::first_size));
        pointer[acpi::rsdp::extended_checksum] = checksum_of(pointer);

        for (auto* description : {&extended, &root, &fixed, &processors, &event_timer, &differentiated})
        {
            seal(*description);
        }
        for (size_t i = 0; i < order.size(); ++i)
        {
            this->emu.write_memory(addresses[i], order[i]->data(), order[i]->size());
        }
        this->emu.write_memory(facs_address, facs.data(), facs.size());

        this->set_configuration_table(uefi::guids::acpi_table, pointer_address);
    }
}
