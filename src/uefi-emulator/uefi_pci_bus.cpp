#include "uefi_internal.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

// The configuration space of the PCI bus: its functions, the two ways to it - by a pair of ports (PCI Local Bus Specification 3.0,
// 3.2.2.3.2) and in memory (PCI Firmware Specification 3.2, chapter 4) -, the capabilities of a function, and the interrupts a function
// sends as messages (6.8).

namespace sogen
{
    namespace pci = uefi::pci;

    namespace
    {
        template <typename T>
        T get(const std::span<const uint8_t> bytes, const size_t offset)
        {
            T value{};
            std::memcpy(&value, bytes.data() + offset, sizeof(value));
            return value;
        }

        template <typename T>
        void put(const std::span<uint8_t> bytes, const size_t offset, const T value)
        {
            std::memcpy(bytes.data() + offset, &value, sizeof(value));
        }

        // An access may begin before the four ports of the data register, or go past them: the rest is not the bus's.
        bool is_pci_data(const uint16_t port)
        {
            return port >= pci::data_port && port < pci::data_port + sizeof(uint32_t);
        }
    }

    // --[ The functions ]-------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::build_pci_bus()
    {
        const auto add = [this](const std::string_view name, const uint8_t device, const uint8_t function, const uint16_t id,
                                const uint8_t base_class, const uint8_t subclass, const uint8_t interface,
                                const uint8_t header) -> pci_function& {
            return this->add_pci_function(name,
                                          {.device = device,
                                           .function = function,
                                           .vendor = pci::intel,
                                           .id = id,
                                           .revision = 2,
                                           .base_class = base_class,
                                           .subclass = subclass,
                                           .interface = interface,
                                           .subsystem_vendor = pci::intel,
                                           .subsystem = id},
                                          header);
        };

        constexpr uint8_t multifunction = 0x80;
        auto& bridge = add("the configuration of the PCI host bridge", pci::bridge_device, 0, pci::bridge_id, 0x06, 0x00, 0x00, 0);
        put(std::span<uint8_t>{bridge.space}, pci::configuration_memory_register, pci::configuration_memory | pci::configuration_memory_on);

        // The chipset's own registers for what the ACPI tables say of it: the ports of the power management, which are on, and the
        // ways of the interrupt pins to the old interrupt controllers, of which there is none.
        auto& old_devices = add("the configuration of the bridge to the old devices", pci::storage_device, 0, pci::old_devices_id, 0x06,
                                0x01, 0x00, multifunction);
        put(std::span<uint8_t>{old_devices.space}, pci::power_ports_register, uint32_t{uefi::power::base} | pci::window_of_ports);
        old_devices.space[pci::power_control_register] = pci::power_ports_on;
        for (const auto place : pci::pin_routes)
        {
            old_devices.space[place] = pci::pin_goes_nowhere;
        }

        // The SATA controller: mass storage, serial ATA, AHCI. Its registers are behind the sixth base address
        // register, where the firmware has put them and turned them on, and its interrupt is pin A.
        auto& controller = add("the configuration of the SATA controller", pci::storage_device, pci::storage_function, pci::storage_id,
                               0x01, 0x06, 0x01, multifunction);
        const std::span<uint8_t> space{controller.space};
        put(space, pci::storage_base_register, static_cast<uint32_t>(pci::storage_registers));
        put(std::span<uint8_t>{controller.writable}, pci::storage_base_register, static_cast<uint32_t>(~(pci::storage_registers_size - 1)));
        put(space, pci::command, static_cast<uint16_t>(pci::memory_enabled | pci::master_enabled));
        controller.space[pci::interrupt_pin] = 1;
        controller.space[pci::interrupt_line] = static_cast<uint8_t>(pci::storage_interrupt_line);
        controller.writable[pci::interrupt_line] = 0xFF;
        controller.writable[pci::cache_line_size] = 0xFF;
        controller.writable[pci::latency_timer] = 0xFF;
        add_power_management(controller, pci::storage_power_management);
        add_messages(controller, pci::storage_messages);

        // One disk, on the first port.
        auto& first = this->storage.ports.front();
        first.present = true;
        this->reset_storage_port(0);
        this->place_storage_registers();

        this->map_registers(
            pci::configuration_memory, pci::configuration_memory_size,
            [this](const uint64_t offset, void* data, const size_t length) {
                const auto value = this->access_configuration(offset, length, std::nullopt);
                std::memcpy(data, &value, std::min(length, sizeof(value)));
            },
            [this](const uint64_t offset, const void* data, const size_t length) {
                uint64_t value{};
                std::memcpy(&value, data, std::min(length, sizeof(value)));
                this->access_configuration(offset, length, value);
            });
    }

    // Each in front of those that are there: the list begins with the one that was added last.
    void uefi_emulator::impl::add_capability(pci_function& function, const uint8_t place, const uint8_t kind)
    {
        function.space[place] = kind;
        function.space[place + 1] = std::exchange(function.space[pci::first_capability], place);
        function.space[pci::status] |= pci::has_capabilities;
    }

    // PCI Bus Power Management Interface Specification 1.2: on (D0) and as good as off (D3hot), from which a function comes back with all
    // it had. It wakes nobody.
    void uefi_emulator::impl::add_power_management(pci_function& function, const uint8_t place)
    {
        add_capability(function, place, pci::power::kind);
        function.power_management = place;
        const std::span<uint8_t> space{function.space};
        put(space, place + pci::power::abilities, pci::power::version);
        put(space, place + pci::power::control, pci::power::keeps_all);
        put(std::span<uint8_t>{function.writable}, place + pci::power::control, pci::power::state);
    }

    // One message, to an address of 32 bits.
    void uefi_emulator::impl::add_messages(pci_function& function, const uint8_t place)
    {
        add_capability(function, place, pci::messages::kind);
        function.messages = place;
        const std::span<uint8_t> writable{function.writable};
        put(writable, place + pci::messages::control, pci::messages::enabled);
        put(writable, place + pci::messages::address, pci::messages::address_bits);
        put(writable, place + pci::messages::data, uint16_t{0xFFFF});
    }

    bool uefi_emulator::impl::pci_function::is_on() const
    {
        return this->power_management == 0 || (this->space[this->power_management + pci::power::control] & pci::power::state) == 0;
    }

    uint16_t uefi_emulator::impl::pci_function::command() const
    {
        return get<uint16_t>(this->space, pci::command);
    }

    bool uefi_emulator::impl::pci_function::sends_messages() const
    {
        return this->messages != 0 && (get<uint16_t>(this->space, this->messages + pci::messages::control) & pci::messages::enabled) != 0;
    }

    // --[ Interrupts ]----------------------------------------------------------------------------------------------------

    // What a function has to report, a bit for each: it holds its pin for as long as there is something, or sends a message for what is
    // new.
    void uefi_emulator::impl::report_of_function(pci_function& function, const uint32_t reasons, const uint32_t line)
    {
        const std::span<uint8_t> space{function.space};
        const auto status = get<uint16_t>(space, pci::status);
        put(space, pci::status, static_cast<uint16_t>(reasons != 0 ? status | pci::interrupt_pending : status & ~pci::interrupt_pending));

        const auto sends = function.sends_messages() && function.is_on() && (function.command() & pci::master_enabled) != 0;
        const auto fresh = reasons & ~std::exchange(function.reported, sends ? reasons : 0);
        const auto holds_pin =
            reasons != 0 && !function.sends_messages() && function.is_on() && (function.command() & pci::interrupt_disabled) == 0;
        if (function.space[pci::interrupt_pin] != 0)
        {
            this->set_interrupt_level(line, holds_pin);
        }
        if (sends && fresh != 0)
        {
            this->take_message(get<uint32_t>(space, function.messages + pci::messages::address),
                               get<uint16_t>(space, function.messages + pci::messages::data));
        }
    }

    // A write of a device to the addresses of the local APICs is an interrupt (Intel 64 and IA-32 Architectures Software Developer's
    // Manual, volume 3, 11.11), and one to the memory is a write.
    void uefi_emulator::impl::take_message(const uint32_t address, const uint32_t data)
    {
        namespace message = uefi::apic::message;
        if ((address & message::address_mask) != message::address_value)
        {
            this->write_for_device(address, std::bit_cast<std::array<uint8_t, sizeof(data)>>(data));
            return;
        }
        if (!this->reaches_processor((address >> message::destination_shift) & 0xFF, (address & message::logical_destination) != 0))
        {
            return;
        }
        this->take_interrupt((data >> 8) & 7, data & 0xFF, (data & message::by_level) != 0);
        this->update_interrupt_line();
    }

    // --[ The two ways to the configuration space ]-----------------------------------------------------------------------

    // The address has the bus, the device, the function and the register as the memory has them: 8, 5, 3 and 12 bits.
    uefi_emulator::impl::pci_function* uefi_emulator::impl::pci_function_at(const uint64_t address)
    {
        return address >> 20 == 0
                   ? this->find_pci_function(static_cast<uint8_t>((address >> 15) & 0x1F), static_cast<uint8_t>((address >> 12) & 7))
                   : nullptr;
    }

    uint64_t uefi_emulator::impl::access_configuration(const uint64_t address, const size_t size, const std::optional<uint64_t> written)
    {
        constexpr uint64_t register_mask = 0xFFF;
        auto* function = this->pci_function_at(address);
        const auto offset = static_cast<size_t>(address & register_mask);
        uint64_t value = written.value_or(0);
        if (!written)
        {
            for (size_t i = 0; i < size; ++i)
            {
                const auto at = offset + i;
                // The functions are of the conventional bus, and have nothing behind their 256 bytes.
                const uint8_t byte = !function || at > register_mask ? 0xFF : at < function->space.size() ? function->space[at] : 0;
                value |= uint64_t{byte} << (8 * i);
            }
        }
        this->note_configuration_access(address, written.has_value(), value);
        if (written && function)
        {
            this->write_configuration(*function, offset, size, value);
        }
        return value;
    }

    void uefi_emulator::impl::write_configuration(pci_function& function, const size_t offset, const size_t size, const uint64_t value)
    {
        const auto placed = [&function] {
            constexpr uint16_t windows_enabled = pci::memory_enabled | pci::ports_enabled;
            return std::tuple{function.command() & windows_enabled, function.is_on(),
                              get<std::array<uint32_t, pci::base_registers>>(function.space, pci::first_base_register)};
        };
        const auto before = placed();
        const auto state = function.power_management + pci::power::control;
        const auto state_before = function.space[state];
        for (size_t i = 0; i < size && offset + i < function.space.size(); ++i)
        {
            auto& byte = function.space[offset + i];
            const auto mask = function.writable[offset + i];
            byte = static_cast<uint8_t>((byte & ~mask) | (static_cast<uint8_t>(value >> (8 * i)) & mask));
        }
        // A state the function does not have is not taken.
        if (const auto wanted = function.space[state] & pci::power::state;
            function.power_management != 0 && wanted != 0 && wanted != pci::power::state)
        {
            function.space[state] = state_before;
        }

        // Where the function's registers answer has changed: they move once this instruction is over.
        const auto moves = placed() != before;
        if (moves)
        {
            this->emu.stop();
        }
        if (function.device == pci::storage_device && function.function == pci::storage_function)
        {
            this->storage.placement_is_stale |= moves;
            this->update_storage_interrupt();
            return;
        }
        this->pci_placement_is_stale |= moves;
        this->update_pci_interrupts();
    }

    std::optional<uint64_t> uefi_emulator::impl::addressed_configuration() const
    {
        const auto address = this->pci_address;
        if ((address & pci::address_enabled) == 0)
        {
            return std::nullopt;
        }
        return uint64_t{(address >> 8) & 0xFFFF} << 12 | (address & 0xFC);
    }

    uint32_t uefi_emulator::impl::read_pci_port(const uint16_t port, const size_t size)
    {
        // The address is a register of 32 bits. A byte in the middle of it is the chipset's reset control.
        if (port == uefi::power::reset_port && size == 1)
        {
            return this->reset_control;
        }
        const auto chosen = this->addressed_configuration();
        if (chosen && port >= pci::data_port && port + size <= pci::data_port + sizeof(uint32_t))
        {
            return static_cast<uint32_t>(this->access_configuration(*chosen + (port - pci::data_port), size, std::nullopt));
        }
        uint32_t value{};
        for (size_t i = 0; i < size; ++i)
        {
            const auto at = static_cast<uint16_t>(port + i);
            uint8_t byte = 0xFF;
            if (at >= pci::address_port && at < pci::data_port)
            {
                byte = static_cast<uint8_t>(this->pci_address >> (8 * (at - pci::address_port)));
            }
            else if (chosen && is_pci_data(at))
            {
                byte = static_cast<uint8_t>(this->access_configuration(*chosen + (at - pci::data_port), 1, std::nullopt));
            }
            value |= uint32_t{byte} << (8 * i);
        }
        return value;
    }

    void uefi_emulator::impl::write_pci_port(const uint16_t port, const size_t size, const uint32_t value)
    {
        // The address is a register of 32 bits, and written as one.
        if (port == pci::address_port && size == sizeof(uint32_t))
        {
            this->pci_address = value;
            return;
        }
        if (port == uefi::power::reset_port && size == 1)
        {
            this->write_reset_control(static_cast<uint8_t>(value));
            return;
        }
        const auto first = std::max(port, pci::data_port);
        const auto last = std::min<size_t>(port + size, pci::data_port + sizeof(uint32_t));
        const auto chosen = this->addressed_configuration();
        if (chosen && first < last)
        {
            this->access_configuration(*chosen + (first - pci::data_port), last - first, value >> (8 * (first - port)));
        }
    }

    void uefi_emulator::impl::note_configuration_access(const uint64_t address, const bool write, const uint64_t value)
    {
        if (const auto* function = this->pci_function_at(address))
        {
            this->note_device_access(function->name, address & 0xFFF, write, value);
            return;
        }

        // What is looked for on the one bus there is is named function by function, the other buses once.
        const auto place = static_cast<uint32_t>(address >> 12);
        const auto bus = place >> 8;
        if (!this->missed_pci_functions.insert(bus == 0 ? place : 0x100).second)
        {
            return;
        }
        const auto from = this->describe_address(this->emu.read_instruction_pointer());
        if (bus == 0)
        {
            this->log.print(color::dark_gray, "UEFI: %s looked for the PCI function 00:%02x.%x, which the machine does not have\n",
                            from.c_str(), (place >> 3) & 0x1F, place & 7);
        }
        else
        {
            this->log.print(color::dark_gray, "UEFI: %s looked for a device on PCI bus %02x; the machine has the one bus, 00\n",
                            from.c_str(), bus);
        }
    }

    void uefi_emulator::impl::write_reset_control(const uint8_t value)
    {
        namespace reg = uefi::power;
        const auto resets = (value & reg::reset_processor) != 0 && (this->reset_control & reg::reset_processor) == 0;
        this->reset_control = value & reg::reset_bits;
        if (resets)
        {
            // A machine that is reset starts its firmware again, which is where this run began.
            this->reset_machine("The program reset the machine at " + this->describe_address(this->emu.read_instruction_pointer()) +
                                ": a " + ((value & reg::reset_system) != 0 ? "hard" : "soft") +
                                " reset through the reset control register (port 0xCF9)");
        }
    }
}
