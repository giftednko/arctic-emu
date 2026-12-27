#include "../uefi_internal.hpp"

#include <algorithm>
#include <span>
#include <vector>

// The description of the machine a firmware hands to the system it boots: the ACPI tables, found through the
// configuration table. The machine here is one processor and memory, with the interrupt hardware of a PC, of
// ACPI's fixed hardware the power management registers and their timer, a PCI bus with a disk controller, and the
// keyboard controller with a keyboard and a mouse.

namespace sogen
{
    bool uefi_emulator::impl::set_configuration_table(const uefi::guid& id, const uint64_t address)
    {
        std::vector<std::pair<uefi::guid, uint64_t>> tables{};

        for (uint64_t i = 0; i < this->configuration_table_count; ++i)
        {
            const auto entry = this->configuration_tables + i * uefi::configuration_table::size;

            tables.emplace_back(
                this->read<uefi::guid>(entry), this->read<uint64_t>(entry + uefi::configuration_table::vendor_table)
            );
        }

        const auto own = this->write_as_firmware();
        const auto existing = std::ranges::find_if(tables, [&](const auto& entry) { return entry.first == id; });

        if (address == 0)
        {
            if (existing == tables.end())
            {
                return true;
            }

            tables.erase(existing);
        }
        else if (existing != tables.end())
        {
            const auto entry = this->configuration_tables
                + (existing - tables.begin()) * uefi::configuration_table::size;

            this->write<uint64_t>(entry + uefi::configuration_table::vendor_table, address);

            return true;
        }
        else
        {
            tables.emplace_back(id, address);
        }

        const auto place = tables.empty()
            ? 0
            : this->try_allocate_firmware(tables.size() * uefi::configuration_table::size, uefi::runtime_services_data);

        if (place == 0 && !tables.empty())
        {
            return false;
        }

        this->configuration_tables = place;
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

        return true;
    }

    uint64_t uefi_emulator::impl::configuration_table(const uefi::guid& id) const
    {
        for (uint64_t i = 0; i < this->configuration_table_count; ++i)
        {
            const auto entry = this->configuration_tables + i * uefi::configuration_table::size;

            if (this->read<uefi::guid>(entry) == id)
            {
                return this->read<uint64_t>(entry + uefi::configuration_table::vendor_table);
            }
        }

        return 0;
    }

    bool uefi_emulator::impl::has_configuration_table(const uefi::guid& id) const
    {
        return this->configuration_table(id) != 0;
    }

    namespace
    {
        constexpr size_t added_tables = 64;

        struct root_tables
        {
            uint64_t extended{};
            uint64_t root{};
        };

        root_tables find_root_tables(const uefi_emulator::impl& firmware)
        {
            namespace rsdp = uefi::acpi::rsdp;

            const auto pointer = firmware.platform_tables;

            return {
                .extended = firmware.read<uint64_t>(pointer + rsdp::xsdt_address),
                .root = firmware.read<uint32_t>(pointer + rsdp::rsdt_address),
            };
        }
    }

    std::vector<uint64_t> uefi_emulator::impl::read_root_tables() const
    {
        namespace header = uefi::acpi::header;

        const auto extended = find_root_tables(*this).extended;

        std::vector<uint64_t> described(
            (this->read<uint32_t>(extended + header::length) - header::size) / sizeof(uint64_t)
        );

        this->emu.read_memory(extended + header::size, described.data(), described.size() * sizeof(uint64_t));

        return described;
    }

    void uefi_emulator::impl::write_root_tables(const std::vector<uint64_t>& described)
    {
        namespace header = uefi::acpi::header;

        const auto [extended, root] = find_root_tables(*this);

        const auto rewrite = [&]<typename Address>(const uint64_t place, Address) {
            uefi::acpi::table bytes(header::size + described.size() * sizeof(Address));
            this->emu.read_memory(place, bytes.data(), header::size);
            uefi::acpi::put(bytes, header::length, static_cast<uint32_t>(bytes.size()));

            for (size_t i = 0; i < described.size(); ++i)
            {
                uefi::acpi::put(bytes, header::size + i * sizeof(Address), static_cast<Address>(described[i]));
            }

            uefi::acpi::seal(bytes);
            this->emu.write_memory(place, bytes.data(), bytes.size());
        };

        rewrite(extended, uint64_t{});
        rewrite(root, uint32_t{});
        this->set_configuration_table(uefi::guids::acpi_table, this->platform_tables);
    }

    void uefi_emulator::impl::build_table_protocol()
    {
        namespace header = uefi::acpi::header;

        const auto signature_at = [this](const uint64_t place) {
            const auto letters = this->read<std::array<char, 4>>(place);
            return std::string{letters.begin(), letters.end()};
        };

        const auto firmwares_own = this->read_root_tables().size();

        std::map<std::string_view, handler> handlers{};

        handlers["InstallAcpiTable"] = [this, signature_at, firmwares_own](call& c) {
            const auto size = c.arg(2);

            if (c.arg(1) == 0 || c.arg(3) == 0 || size < header::size
                || size != this->read<uint32_t>(c.arg(1) + header::length))
            {
                return uefi::invalid_parameter;
            }

            const auto signature = signature_at(c.arg(1));

            if (signature == "FACP" || signature == "DSDT" || signature == "FACS")
            {
                return uefi::access_denied;
            }

            if (size > this->ram_top)
            {
                return uefi::out_of_resources;
            }

            auto described = this->read_root_tables();
            uefi::acpi::table bytes(size);

            if (!this->try_read_memory(c.arg(1), bytes.data(), bytes.size()))
            {
                return uefi::invalid_parameter;
            }

            const auto address = described.size() < firmwares_own + added_tables
                ? this->allocate_pool(uefi::acpi_reclaim_memory, size)
                : 0;

            if (address == 0)
            {
                return uefi::out_of_resources;
            }

            uefi::acpi::seal(bytes);
            this->emu.write_memory(address, bytes.data(), bytes.size());
            described.push_back(address);
            this->write_root_tables(described);
            this->write<uint64_t>(c.arg(3), address);

            this->observe({
                .what = uefi_observation::kind::acpi_table_installed,
                .actor = c.caller(),
                .target = signature,
                .address = address,
                .size = size,
            });

            return uefi::success;
        };

        // The key of a table is where it is.
        handlers["UninstallAcpiTable"] = [this, signature_at, firmwares_own](call& c) {
            auto described = this->read_root_tables();
            const auto added = std::span{described}.subspan(std::min(firmwares_own, described.size()));
            const auto found = std::ranges::find(added, c.arg(1));

            if (found == added.end())
            {
                return uefi::not_found;
            }

            described.erase(
                described.begin() + static_cast<ptrdiff_t>(firmwares_own) + std::distance(added.begin(), found)
            );

            this->write_root_tables(described);

            this->observe({
                .what = uefi_observation::kind::acpi_table_installed,
                .actor = c.caller(),
                .target = signature_at(c.arg(1)),
                .address = c.arg(1),
            });

            this->free_pool(c.arg(1));

            return uefi::success;
        };

        constexpr std::array<std::string_view, 2> names{"InstallAcpiTable", "UninstallAcpiTable"};
        const auto protocol = this->allocate_firmware(names.size() * sizeof(uint64_t));

        this->fill_table(protocol, 0, "AcpiTable", names, handlers);

        uint64_t handle{};
        this->install_protocol(handle, uefi::guids::acpi_table_protocol, protocol);
    }

    void uefi_emulator::impl::build_platform_tables()
    {
        namespace acpi = uefi::acpi;
        namespace aml = uefi::aml;
        using acpi::description_table;
        using acpi::put;
        using acpi::put_text;
        using acpi::table;

        // The firmware's control structure is the one table a system writes to, and it stays where it is for good.
        const auto facs_address = this->allocate_pages(uefi::acpi_memory_nvs, 1);
        table facs(acpi::facs::size);

        put_text(facs, acpi::facs::signature, "FACS");
        put(facs, acpi::facs::length, static_cast<uint32_t>(acpi::facs::size));
        facs[acpi::facs::version] = acpi::facs::current_version;

        // The namespace: the PCI bus under the system bus, with what it hands its devices - the bus numbers, the
        // ports but for the two of the configuration space, which are its own, the memory behind the machine's, and
        // the places of the devices that are no functions of it - and with the ways of the devices' interrupt pins.
        constexpr uint8_t bus_numbers = 2;
        constexpr uint8_t ports = 1;
        constexpr uint8_t whole_range = 3;

        const auto windows = this->memory_of_bus();

        auto handed_on = aml::join({
            aml::word_range(bus_numbers, 0, 0, 0xFF),
            {0x47, 0x01, 0xF8, 0x0C, 0xF8, 0x0C, 0x01, 0x08},
            aml::word_range(ports, whole_range, 0, uefi::pci::address_port - 1),
            aml::word_range(ports, whole_range, uefi::pci::data_port + 4, 0xFFFF),
            aml::memory_range(
                static_cast<uint32_t>(windows.front().first), static_cast<uint32_t>(windows.front().second)
            ),
            aml::memory_range(
                static_cast<uint32_t>(windows.back().first), static_cast<uint32_t>(windows.back().second)
            ),
        });

        for (const auto& device : this->devices)
        {
            for (const auto& range : device->fixed_memory())
            {
                handed_on = aml::join({handed_on, aml::memory_range(range.first, range.first + range.size - 1)});
            }
        }

        const auto pins = this->describe_pins();

        // Below the bus the two devices of the keyboard controller, as a PC names them: the keyboard with the
        // controller's two ports and its line, and the mouse with a line of its own (ACPI 6.5, 6.4.2: a port
        // descriptor that decodes 16 bits, and an interrupt descriptor without flags, an edge that is high).
        const auto keyboard = aml::device(
            "KBD",
            aml::join({
                aml::named("_HID", aml::integer(aml::eisa_id("PNP0303"))),
                aml::named(
                    "_CRS",
                    aml::resources({
                        aml::ports_at(uefi::input::data_port, 1),
                        aml::ports_at(uefi::input::command_port, 1),
                        aml::interrupt_line(uefi::input::keyboard_line),
                    })
                ),
            })
        );

        const auto mouse = aml::device(
            "MOU",
            aml::join({
                aml::named("_HID", aml::integer(aml::eisa_id("PNP0F13"))),
                aml::named("_CRS", aml::resources({aml::interrupt_line(uefi::input::mouse_line)})),
            })
        );

        // The event timer. The lines it can take over are those of the interval timer and of the clock, which have
        // them.
        const auto event_timer_device = aml::device(
            "HPET",
            aml::join({
                aml::named("_HID", aml::integer(aml::eisa_id("PNP0103"))),
                aml::named(
                    "_CRS",
                    aml::resources({
                        aml::memory_at(
                            static_cast<uint32_t>(uefi::hpet::address), static_cast<uint32_t>(uefi::hpet::size), true
                        ),
                    })
                ),
            })
        );

        auto below_the_bus = aml::join({keyboard, mouse, event_timer_device});

        for (const auto& device : this->devices)
        {
            below_the_bus = aml::join({below_the_bus, device->namespace_entry()});
        }

        // The processor by the number the table of the interrupt controllers has for it.
        const auto the_processor = aml::device(
            "CPU0",
            aml::join({
                aml::named("_HID", aml::text("ACPI0007")),
                aml::named("_UID", aml::integer(0)),
            })
        );

        const auto bus = aml::device(
            "PCI0",
            aml::join({
                aml::named("_HID", aml::integer(aml::eisa_id("PNP0A03"))),
                aml::named("_UID", aml::integer(0)),
                aml::named("_BBN", aml::integer(0)),
                aml::named("_CRS", aml::resources({handed_on})),
                pins.on_the_bus,
                below_the_bus,
            })
        );

        const auto space = aml::scope("\\_SB", aml::join({the_processor, bus}));

        // And the one state of sleep the machine has: S5, off, by the type a system writes to the control register
        // for it.
        const auto definitions = aml::join({
            space,
            aml::named(
                "\\_S5",
                aml::package({
                    aml::integer(uefi::power::off_type),
                    aml::integer(uefi::power::off_type),
                    aml::integer(0),
                    aml::integer(0),
                })
            ),
            pins.at_the_root,
        });

        auto differentiated = description_table(
            "DSDT", acpi::header::size + definitions.size(), acpi::definition_block_revision
        );

        std::ranges::copy(definitions, differentiated.begin() + static_cast<std::ptrdiff_t>(acpi::header::size));

        auto processors = description_table(
            "APIC",
            acpi::madt::size + acpi::madt::local_apic::size + acpi::madt::io_apic::size
                + 2 * acpi::madt::interrupt_override::size + acpi::madt::local_apic_nmi::size,
            acpi::madt::revision
        );

        put(processors, acpi::madt::local_apic_address, static_cast<uint32_t>(uefi::apic::address));
        put(processors, acpi::madt::flags, acpi::madt::legacy_controllers);

        const auto processor = acpi::madt::size;
        processors[processor + acpi::madt::local_apic::type] = acpi::madt::local_apic::type_value;
        processors[processor + acpi::madt::local_apic::length] = static_cast<uint8_t>(acpi::madt::local_apic::size);
        put(processors, processor + acpi::madt::local_apic::flags, acpi::madt::local_apic::enabled);

        const auto controller = processor + acpi::madt::local_apic::size;
        processors[controller + acpi::madt::io_apic::type] = acpi::madt::io_apic::type_value;
        processors[controller + acpi::madt::io_apic::length] = static_cast<uint8_t>(acpi::madt::io_apic::size);
        processors[controller + acpi::madt::io_apic::id] = uefi::io_apic::the_id;

        put(processors, controller + acpi::madt::io_apic::address, static_cast<uint32_t>(uefi::io_apic::address));

        // The interval timer is on another line of the I/O APIC than of the PC's old controllers. And ACPI's interrupt
        // is a level on its line, where the lines of the old controllers are edges.
        const auto override_line =
            [&processors](const size_t entry, const uint32_t source, const uint32_t interrupt, const uint16_t flags) {
                processors[entry + acpi::madt::interrupt_override::type] = acpi::madt::interrupt_override::type_value;

                processors[entry + acpi::madt::interrupt_override::length] = static_cast<uint8_t>(
                    acpi::madt::interrupt_override::size
                );

                processors[entry + acpi::madt::interrupt_override::source] = static_cast<uint8_t>(source);

                put(processors, entry + acpi::madt::interrupt_override::interrupt, interrupt);
                put(processors, entry + acpi::madt::interrupt_override::flags, flags);
            };

        const auto timer = controller + acpi::madt::io_apic::size;
        override_line(timer, uefi::legacy::timer_line, uefi::legacy::timer_line_of_io_apic, 0);

        const auto level = timer + acpi::madt::interrupt_override::size;

        override_line(
            level,
            uefi::power::interrupt_line,
            uefi::power::interrupt_line,
            acpi::madt::interrupt_override::level_active_high
        );

        const auto non_maskable = level + acpi::madt::interrupt_override::size;
        processors[non_maskable + acpi::madt::local_apic_nmi::type] = acpi::madt::local_apic_nmi::type_value;

        processors[non_maskable + acpi::madt::local_apic_nmi::length] = static_cast<uint8_t>(
            acpi::madt::local_apic_nmi::size
        );

        processors[non_maskable + acpi::madt::local_apic_nmi::processor_uid] =
            acpi::madt::local_apic_nmi::every_processor;

        processors[non_maskable + acpi::madt::local_apic_nmi::local_line] = 1;

        auto event_timer = description_table("HPET", acpi::hpet::size, acpi::hpet::revision);
        put(event_timer, acpi::hpet::block_id, static_cast<uint32_t>(uefi::hpet::capabilities_value));
        event_timer[acpi::hpet::register_bits] = 64;
        put(event_timer, acpi::hpet::address, uefi::hpet::address);
        put(event_timer, acpi::hpet::minimum_tick, uint16_t{0x80});

        auto fixed = description_table("FACP", acpi::fadt::size, acpi::fadt::revision);
        fixed[acpi::fadt::preferred_profile] = acpi::fadt::desktop;
        put(fixed, acpi::fadt::level2_latency, acpi::fadt::no_level2);
        put(fixed, acpi::fadt::level3_latency, acpi::fadt::no_level3);
        fixed[acpi::fadt::minor_version] = acpi::fadt::minor_revision;

        put(fixed,
            acpi::fadt::iapc_boot_arch,
            static_cast<uint16_t>(
                acpi::fadt::legacy_devices | acpi::fadt::keyboard_controller | acpi::fadt::vga_not_present
            ));

        fixed[acpi::fadt::day_alarm] = static_cast<uint8_t>(uefi::cmos::register_d);
        fixed[acpi::fadt::century] = static_cast<uint8_t>(uefi::cmos::century);

        put(fixed,
            acpi::fadt::flags,
            acpi::fadt::wbinvd | acpi::fadt::proc_c1 | acpi::fadt::no_sleep_button | acpi::fadt::timer_of_32_bits
                | acpi::fadt::reset_register_supported);

        fixed[acpi::fadt::reset_register + acpi::generic_address::space] = acpi::generic_address::ports;
        fixed[acpi::fadt::reset_register + acpi::generic_address::bit_width] = 8;
        fixed[acpi::fadt::reset_register + acpi::generic_address::access_size] = acpi::generic_address::bytes;

        put(fixed, acpi::fadt::reset_register + acpi::generic_address::address, uint64_t{uefi::power::reset_port});
        fixed[acpi::fadt::reset_value] = uefi::power::reset_value;
        put(fixed, acpi::fadt::sci_interrupt, static_cast<uint16_t>(uefi::power::interrupt_line));

        // A block of the power management registers is named twice, as a port and as a generic address.
        const auto block = [&fixed](
                               const uint64_t port_field,
                               const uint64_t length_field,
                               const uint64_t generic,
                               const uint16_t offset,
                               const uint8_t length,
                               const uint8_t access
                           ) {
            const auto port = static_cast<uint32_t>(uefi::power::base + offset);
            put(fixed, port_field, port);

            fixed[length_field] = length;
            fixed[generic + acpi::generic_address::space] = acpi::generic_address::ports;
            fixed[generic + acpi::generic_address::bit_width] = static_cast<uint8_t>(length * 8);
            fixed[generic + acpi::generic_address::access_size] = access;

            put(fixed, generic + acpi::generic_address::address, uint64_t{port});
        };

        block(
            acpi::fadt::pm1a_event_block,
            acpi::fadt::pm1_event_length,
            acpi::fadt::x_pm1a_event_block,
            uefi::power::status,
            4,
            acpi::generic_address::words
        );

        block(
            acpi::fadt::pm1a_control_block,
            acpi::fadt::pm1_control_length,
            acpi::fadt::x_pm1a_control_block,
            uefi::power::control,
            2,
            acpi::generic_address::words
        );

        block(
            acpi::fadt::pm_timer_block,
            acpi::fadt::pm_timer_length,
            acpi::fadt::x_pm_timer_block,
            uefi::power::timer,
            4,
            acpi::generic_address::double_words
        );

        auto configuration = description_table("MCFG", acpi::mcfg::size, acpi::mcfg::revision);
        put(configuration, acpi::mcfg::address, uefi::pci::configuration_memory);
        configuration[acpi::mcfg::last_bus] = 0xFF;

        // The tables the root tables name, the fixed one first.
        std::vector<table> descriptions{
            std::move(fixed),
            std::move(processors),
            std::move(event_timer),
            std::move(configuration),
        };

        for (const auto& device : this->devices)
        {
            std::ranges::move(device->description_tables(), std::back_inserter(descriptions));
        }

        auto extended = description_table("XSDT", acpi::header::size + descriptions.size() * sizeof(uint64_t), 1);
        auto root = description_table("RSDT", acpi::header::size + descriptions.size() * sizeof(uint32_t), 1);
        table pointer(acpi::rsdp::size);

        // The tables stand one behind the other in memory the system may take back once it has read them, with room
        // behind the two root tables for what a program adds.
        std::vector<table*> order{&pointer, &extended, &root, &differentiated};

        std::ranges::transform(descriptions, std::back_inserter(order), [](table& description) {
            return &description;
        });

        std::vector<uint64_t> addresses{};
        uint64_t total{};

        for (const auto* bytes : order)
        {
            addresses.push_back(total);

            const auto more = bytes == &extended ? added_tables * sizeof(uint64_t)
                : bytes == &root                 ? added_tables * sizeof(uint32_t)
                                                 : 0;

            total += (bytes->size() + more + 15) & ~size_t{15};
        }

        const auto base = this->allocate_pages(
            uefi::acpi_reclaim_memory, (total + uefi::page_size - 1) / uefi::page_size
        );

        for (auto& address : addresses)
        {
            address += base;
        }

        const auto pointer_address = addresses[0];
        const auto extended_address = addresses[1];
        const auto root_address = addresses[2];
        const auto differentiated_address = addresses[3];
        const auto described = std::span{addresses}.subspan(4);

        auto& fixed_table = descriptions.front();
        put(fixed_table, acpi::fadt::firmware_ctrl, static_cast<uint32_t>(facs_address));
        put(fixed_table, acpi::fadt::dsdt, static_cast<uint32_t>(differentiated_address));
        put(fixed_table, acpi::fadt::x_dsdt, differentiated_address);

        for (size_t i = 0; i < described.size(); ++i)
        {
            put(extended, acpi::header::size + i * sizeof(uint64_t), described[i]);
            put(root, acpi::header::size + i * sizeof(uint32_t), static_cast<uint32_t>(described[i]));
        }

        put_text(pointer, acpi::rsdp::signature, "RSD PTR ");
        put_text(pointer, acpi::rsdp::oem_id, acpi::oem_id);
        pointer[acpi::rsdp::revision] = acpi::rsdp::current_revision;

        put(pointer, acpi::rsdp::rsdt_address, static_cast<uint32_t>(root_address));
        put(pointer, acpi::rsdp::length, static_cast<uint32_t>(acpi::rsdp::size));
        put(pointer, acpi::rsdp::xsdt_address, extended_address);

        pointer[acpi::rsdp::checksum] = acpi::checksum_of(std::span{pointer}.first(acpi::rsdp::first_size));
        pointer[acpi::rsdp::extended_checksum] = acpi::checksum_of(pointer);

        for (auto* description : std::span{order}.subspan(1))
        {
            acpi::seal(*description);
        }

        for (size_t i = 0; i < order.size(); ++i)
        {
            this->emu.write_memory(addresses[i], order[i]->data(), order[i]->size());
        }

        this->emu.write_memory(facs_address, facs.data(), facs.size());

        this->platform_tables = pointer_address;
        this->set_configuration_table(uefi::guids::acpi1_table, pointer_address);
        this->set_configuration_table(uefi::guids::acpi_table, pointer_address);
    }
}
