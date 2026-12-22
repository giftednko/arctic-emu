#include "uefi_internal.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cinttypes>
#include <cstring>

// The machine's PCI bus and the disk controller on it: a host bridge, the chipset's bridge to the devices of the old
// PC, and the chipset's SATA controller in AHCI mode (Serial ATA AHCI 1.3.1), whose first port has the disk the
// firmware serves through its own protocols. A system that brings its own driver reads and writes that same disk
// through the controller's registers, with the commands of a SATA disk (ACS-3).

namespace sogen
{
    namespace
    {
        constexpr uint64_t sector_size = uefi::virtual_disk::sector_size;

        template <typename T>
        void put(std::span<uint8_t> bytes, const size_t offset, const T value)
        {
            std::memcpy(bytes.data() + offset, &value, sizeof(value));
        }

        template <typename T>
        T get(const std::span<const uint8_t> bytes, const size_t offset)
        {
            T value{};
            std::memcpy(&value, bytes.data() + offset, sizeof(value));
            return value;
        }

        // What IDENTIFY DEVICE tells of the disk: a disk without moving parts that takes addresses of 48 bits, DMA
        // and queued commands, and none of the optional command sets.
        std::array<uint16_t, 256> identify_data(const uint64_t sectors)
        {
            std::array<uint16_t, 256> words{};
            const auto text = [&](const size_t first, const size_t count, const std::string_view value) {
                std::string padded{value};
                padded.resize(count * 2, ' ');
                for (size_t i = 0; i < count; ++i)
                {
                    words[first + i] =
                        static_cast<uint16_t>((static_cast<uint8_t>(padded[2 * i]) << 8) | static_cast<uint8_t>(padded[2 * i + 1]));
                }
            };

            words[0] = 0x0040;
            words[1] = 16383;
            words[3] = 16;
            words[6] = 63;
            text(10, 10, "ARCTIC00000000000001");
            text(23, 4, "1.0");
            text(27, 20, "ARCTIC DISK");
            words[47] = 0x8000;
            // LBA, DMA, IORDY.
            words[49] = 0x2F00;
            words[50] = 0x4000;
            words[53] = 0x0006;
            const auto short_sectors = static_cast<uint32_t>(std::min<uint64_t>(sectors, 0x0FFFFFFF));
            words[60] = static_cast<uint16_t>(short_sectors);
            words[61] = static_cast<uint16_t>(short_sectors >> 16);
            words[63] = 0x0007;
            words[64] = 0x0003;
            words[65] = 120;
            words[66] = 120;
            words[67] = 120;
            words[68] = 120;
            // A queue of 32 commands; SATA of the first three generations with queued commands.
            words[75] = uefi::ahci::slots - 1;
            words[76] = 0x010E;
            words[80] = 0x03F0;
            // Power management, the write cache, look-ahead and NOP; addresses of 48 bits and the two FLUSH CACHE.
            words[82] = 0x4068;
            words[83] = 0x7400;
            words[84] = 0x4000;
            words[85] = 0x4068;
            words[86] = 0x3400;
            words[87] = 0x4000;
            words[88] = 0x407F;
            for (size_t i = 0; i < 4; ++i)
            {
                words[100 + i] = static_cast<uint16_t>(sectors >> (16 * i));
            }
            words[106] = 0x4000;
            words[217] = 0x0001;
            words[222] = 0x1020;

            // The last word has a signature and the byte that makes the 512 add up to zero.
            words[255] = 0x00A5;
            uint8_t sum{};
            for (const auto word : words)
            {
                sum = static_cast<uint8_t>(sum + (word & 0xFF) + (word >> 8));
            }
            words[255] = static_cast<uint16_t>(0x00A5 | (static_cast<uint8_t>(0U - sum) << 8));
            return words;
        }
    }

    // --[ The PCI bus ]-----------------------------------------------------------------------------------------------

    void uefi_emulator::impl::build_pci_bus()
    {
        namespace pci = uefi::pci;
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
        add("the configuration of the PCI host bridge", pci::bridge_device, 0, pci::bridge_id, 0x06, 0x00, 0x00, 0);
        add("the configuration of the bridge to the old devices", pci::storage_device, 0, pci::old_devices_id, 0x06, 0x01, 0x00,
            multifunction);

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

        // One disk, on the first port.
        auto& first = this->storage.ports.front();
        first.present = true;
        this->reset_storage_port(0);
        this->place_storage_registers();
    }

    uefi_emulator::impl::pci_function* uefi_emulator::impl::addressed_pci_function()
    {
        const auto address = this->pci_address;
        if ((address & uefi::pci::address_enabled) == 0 || ((address >> 16) & 0xFF) != 0)
        {
            return nullptr;
        }
        return this->find_pci_function(static_cast<uint8_t>((address >> 11) & 0x1F), static_cast<uint8_t>((address >> 8) & 7));
    }

    namespace
    {
        // An access may begin before the four ports of the data register, or go past them: the rest is not the bus's.
        bool is_pci_data(const uint16_t port)
        {
            return port >= uefi::pci::data_port && port < uefi::pci::data_port + sizeof(uint32_t);
        }
    }

    uint32_t uefi_emulator::impl::read_pci_port(const uint16_t port, const size_t size)
    {
        namespace pci = uefi::pci;
        // The address is a register of 32 bits. A byte in the middle of it is the chipset's reset control.
        if (port == uefi::power::reset_port && size == 1)
        {
            return this->reset_control;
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
            else if (const auto* function = is_pci_data(at) ? this->addressed_pci_function() : nullptr)
            {
                byte = function->space[(this->pci_address & 0xFC) + (at - pci::data_port)];
            }
            value |= uint32_t{byte} << (8 * i);
        }
        this->note_pci_access(port, size, false, value);
        return value;
    }

    bool uefi_emulator::impl::note_unreadable_file()
    {
        if (!this->disk || this->disk->unreadable().empty())
        {
            return false;
        }
        if (this->unreadable_files.insert(this->disk->unreadable()).second)
        {
            this->log.warn("UEFI: the disk cannot read %s on the host: the sectors of that file are an error of the disk\n",
                           utf8_path_string(this->disk->unreadable()).c_str());
        }
        return true;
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

    void uefi_emulator::impl::note_pci_access(const uint16_t port, const size_t size, const bool write, const uint32_t value)
    {
        namespace pci = uefi::pci;
        if (port + size <= pci::data_port || (this->pci_address & pci::address_enabled) == 0)
        {
            return;
        }

        const auto first = static_cast<uint16_t>(std::max(port, pci::data_port));
        const auto offset = (this->pci_address & 0xFC) + (first - pci::data_port);
        if (const auto* function = this->addressed_pci_function())
        {
            this->note_device_access(function->name, offset, write, value >> (8 * (first - port)));
            return;
        }

        // What is looked for on the one bus there is is named function by function, the other buses once.
        const auto place = (this->pci_address >> 8) & 0xFFFF;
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

    void uefi_emulator::impl::write_pci_port(const uint16_t port, const size_t size, const uint32_t value)
    {
        namespace pci = uefi::pci;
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
        if (port + size <= pci::data_port)
        {
            return;
        }

        this->note_pci_access(port, size, true, value);
        auto* function = this->addressed_pci_function();
        if (!function)
        {
            return;
        }
        const auto placed = [function] {
            const std::span<const uint8_t> space{function->space};
            constexpr uint16_t windows_enabled = pci::memory_enabled | pci::ports_enabled;
            return std::pair{get<uint16_t>(space, pci::command) & windows_enabled,
                             get<std::array<uint32_t, pci::base_registers>>(space, pci::first_base_register)};
        };
        const auto before = placed();
        for (size_t i = 0; i < size; ++i)
        {
            const auto place = static_cast<uint16_t>(port + i);
            if (!is_pci_data(place))
            {
                continue;
            }
            const auto at = (this->pci_address & 0xFC) + (place - pci::data_port);
            const auto mask = function->writable[at];
            function->space[at] = static_cast<uint8_t>((function->space[at] & ~mask) | (static_cast<uint8_t>(value >> (8 * i)) & mask));
        }

        if (function->device == pci::storage_device && function->function == pci::storage_function)
        {
            // Where the controller's registers answer has changed: they move once this instruction is over.
            if (placed() != before)
            {
                this->storage.placement_is_stale = true;
                this->emu.stop();
            }
            this->update_storage_interrupt();
            return;
        }
        if (placed() != before)
        {
            this->pci_placement_is_stale = true;
            this->emu.stop();
        }
        this->update_pci_interrupts();
    }

    // --[ The SATA controller ]---------------------------------------------------------------------------------------

    void uefi_emulator::impl::place_storage_registers()
    {
        namespace pci = uefi::pci;
        auto& hba = this->storage;
        hba.placement_is_stale = false;
        const auto controller = std::ranges::find_if(this->pci_functions, [](const pci_function& entry) {
            return entry.device == pci::storage_device && entry.function == pci::storage_function;
        });
        if (controller == this->pci_functions.end())
        {
            return;
        }

        const std::span<const uint8_t> space{controller->space};
        const auto enabled = (get<uint16_t>(space, pci::command) & pci::memory_enabled) != 0;
        const auto base = uint64_t{get<uint32_t>(space, pci::storage_base_register)} & ~(pci::storage_registers_size - 1);
        // Above the memory and the display's frame buffer and below the APICs is where a device's registers can be.
        const auto wanted = enabled && base >= this->pci_memory_base && base + pci::storage_registers_size - 1 <= pci::memory_window_top
                                ? std::optional{base}
                                : std::nullopt;
        this->map_storage_registers(wanted);
    }

    void uefi_emulator::impl::map_storage_registers(const std::optional<uint64_t> address)
    {
        namespace pci = uefi::pci;
        auto& hba = this->storage;
        if (address == hba.registers_at)
        {
            return;
        }

        if (hba.registers_at)
        {
            this->unmap_registers(*hba.registers_at & ~(uefi::page_size - 1));
        }
        hba.registers_at = address;
        if (!address)
        {
            return;
        }

        // The registers are 32 bits wide, in 2 KiB of the page they are mapped with.
        const auto first = *address & (uefi::page_size - 1);
        this->map_registers(
            *address - first, uefi::page_size,
            [this, first](const uint64_t offset, void* data, const size_t length) {
                uint64_t value = ~uint64_t{0};
                if (offset >= first && offset - first < pci::storage_registers_size)
                {
                    const auto at = offset - first;
                    value = uint64_t{this->read_storage_register(at & ~uint64_t{3})} >> ((at & 3) * 8);
                    this->note_device_access("the SATA controller", at, false, length < sizeof(value) ? value & 0xFFFFFFFF : value);
                }
                std::memcpy(data, &value, std::min(length, sizeof(value)));
            },
            [this, first](const uint64_t offset, const void* data, const size_t length) {
                if (offset < first || offset - first >= pci::storage_registers_size)
                {
                    return;
                }
                const auto at = offset - first;
                uint32_t value{};
                std::memcpy(&value, data, std::min(length, sizeof(value)));
                this->note_device_access("the SATA controller", at, true, value);
                if (length < sizeof(uint32_t))
                {
                    const auto shift = (at & 3) * 8;
                    const auto mask = ((uint32_t{1} << (length * 8)) - 1) << shift;
                    value = (this->read_storage_register(at & ~uint64_t{3}) & ~mask) | ((value << shift) & mask);
                }
                this->write_storage_register(at & ~uint64_t{3}, value);
            });
    }

    void uefi_emulator::impl::reset_storage_port(const size_t index)
    {
        namespace reg = uefi::ahci;
        auto& port = this->storage.ports[index];
        port.status = 0;
        port.active = 0;
        port.issued = 0;
        port.halted = false;
        port.resetting = false;
        port.link_control = 0;
        if (!port.present)
        {
            port.task_file = reg::no_task_file;
            port.signature = reg::no_signature;
            port.link_status = 0;
            port.link_error = 0;
            return;
        }

        // The disk answers a reset with its signature, and the link has come up.
        port.task_file = reg::reset_task_file;
        port.signature = reg::disk_signature;
        port.link_status = reg::link_up;
        port.link_error = reg::link_exchanged | reg::link_changed;
        this->post_storage_fis(index, reg::register_fis, false, 0, reg::disk_signature >> 8, reg::disk_signature & 0xFF);
    }

    std::array<uint16_t, 256> uefi_emulator::impl::identify_disk() const
    {
        return identify_data(this->disk ? this->disk->sectors() : 0);
    }

    uint32_t uefi_emulator::impl::storage_port_status(const size_t index) const
    {
        namespace reg = uefi::ahci;
        const auto& port = this->storage.ports[index];
        return port.status | ((port.link_error & reg::link_exchanged) != 0 ? reg::connect_changed : 0) |
               ((port.link_error & reg::link_changed) != 0 ? reg::link_state_changed : 0);
    }

    void uefi_emulator::impl::update_storage_interrupt()
    {
        namespace reg = uefi::ahci;
        namespace pci = uefi::pci;
        auto& hba = this->storage;
        for (size_t i = 0; i < hba.ports.size(); ++i)
        {
            if ((this->storage_port_status(i) & hba.ports[i].enable) != 0)
            {
                hba.interrupt_status |= uint32_t{1} << i;
            }
        }

        const auto controller = std::ranges::find_if(this->pci_functions, [](const pci_function& entry) {
            return entry.device == pci::storage_device && entry.function == pci::storage_function;
        });
        if (controller == this->pci_functions.end())
        {
            return;
        }
        const auto pending = hba.interrupt_status != 0 && (hba.control & reg::interrupts_enabled) != 0;
        const std::span<uint8_t> space{controller->space};
        const auto status = get<uint16_t>(space, pci::status);
        put(space, pci::status, static_cast<uint16_t>(pending ? status | pci::interrupt_pending : status & ~pci::interrupt_pending));
        this->set_interrupt_level(pci::storage_interrupt_line,
                                  pending && (get<uint16_t>(space, pci::command) & pci::interrupt_disabled) == 0);
    }

    uint32_t uefi_emulator::impl::read_storage_register(const uint64_t offset) const
    {
        namespace reg = uefi::ahci;
        const auto& hba = this->storage;
        if (offset < reg::first_port)
        {
            switch (offset)
            {
            case reg::capabilities:
                return reg::capabilities_value;
            case reg::control:
                return hba.control;
            case reg::interrupt_status:
                return hba.interrupt_status;
            case reg::ports_implemented:
                return (uint32_t{1} << reg::ports) - 1;
            case reg::version:
                return reg::version_value;
            default:
                return 0;
            }
        }

        const auto index = (offset - reg::first_port) / reg::port_size;
        if (index >= hba.ports.size())
        {
            return 0;
        }
        const auto& port = hba.ports[index];
        switch ((offset - reg::first_port) % reg::port_size)
        {
        case reg::command_list:
            return port.command_list;
        case reg::command_list_high:
            return port.command_list_high;
        case reg::received:
            return port.received;
        case reg::received_high:
            return port.received_high;
        case reg::port_status:
            return this->storage_port_status(index);
        case reg::port_enable:
            return port.enable;
        case reg::port_command:
            return port.command | reg::spun_up | reg::powered;
        case reg::task_file:
            return port.task_file;
        case reg::signature:
            return port.signature;
        case reg::link_status:
            return port.link_status;
        case reg::link_control:
            return port.link_control;
        case reg::link_error:
            return port.link_error;
        case reg::active:
            return port.active;
        case reg::issued:
            return port.issued;
        default:
            return 0;
        }
    }

    void uefi_emulator::impl::write_storage_register(const uint64_t offset, const uint32_t value)
    {
        namespace reg = uefi::ahci;
        auto& hba = this->storage;
        if (offset < reg::first_port)
        {
            if (offset == reg::control)
            {
                if ((value & reg::controller_reset) != 0)
                {
                    hba.control = reg::controller_enabled;
                    hba.interrupt_status = 0;
                    for (size_t i = 0; i < hba.ports.size(); ++i)
                    {
                        hba.ports[i].command = 0;
                        hba.ports[i].enable = 0;
                        this->reset_storage_port(i);
                    }
                }
                else
                {
                    hba.control = reg::controller_enabled | (value & reg::interrupts_enabled);
                }
            }
            else if (offset == reg::interrupt_status)
            {
                hba.interrupt_status &= ~value;
            }
            this->update_storage_interrupt();
            return;
        }

        const auto index = static_cast<size_t>((offset - reg::first_port) / reg::port_size);
        if (index >= hba.ports.size())
        {
            return;
        }
        auto& port = hba.ports[index];
        switch ((offset - reg::first_port) % reg::port_size)
        {
        case reg::command_list:
            port.command_list = value & ~uint32_t{0x3FF};
            break;
        case reg::command_list_high:
            port.command_list_high = value;
            break;
        case reg::received:
            port.received = value & ~uint32_t{0xFF};
            break;
        case reg::received_high:
            port.received_high = value;
            break;
        case reg::port_status:
            port.status &= ~value;
            break;
        case reg::port_enable:
            port.enable = value & reg::port_enable_bits;
            break;
        case reg::port_command: {
            const auto was_started = (port.command & reg::started) != 0;
            port.command = (port.command & reg::current_slot) | (value & (reg::started | reg::receives));
            // The two engines run when they are started. The list of commands is empty when its engine stops, and
            // a command that had held the port up is forgotten with it.
            port.command |= (port.command & reg::started) != 0 ? reg::running : 0;
            port.command |= (port.command & reg::receives) != 0 ? reg::receiving : 0;
            if (was_started && (port.command & reg::started) == 0)
            {
                port.command &= ~reg::current_slot;
                port.issued = 0;
                port.active = 0;
                port.halted = false;
            }
            if ((value & reg::clears_busy) != 0)
            {
                port.task_file &= ~uint32_t{uefi::ata::busy | uefi::ata::data_request};
            }
            break;
        }
        case reg::link_control:
            // The link is reset while the field asks for it, and comes up again when it lets go.
            if ((port.link_control & reg::link_detect) == reg::link_reset && (value & reg::link_detect) != reg::link_reset)
            {
                port.link_control = value;
                this->reset_storage_port(index);
            }
            else
            {
                port.link_control = value;
                if ((value & reg::link_detect) == reg::link_reset)
                {
                    port.link_status = 0;
                    port.task_file = reg::no_task_file;
                }
            }
            break;
        case reg::link_error:
            port.link_error &= ~value;
            break;
        case reg::active:
            port.active |= value;
            break;
        case reg::issued:
            port.issued |= value;
            break;
        default:
            break;
        }

        this->run_storage_commands(index);
        this->update_storage_interrupt();
    }

    bool uefi_emulator::impl::is_device_reachable(const uint64_t address, const uint64_t size) const
    {
        const auto within = [&](const uint64_t base, const uint64_t end) {
            return address >= base && address <= end && size <= end - address;
        };
        return within(0, this->ram_top) || within(this->frame_buffer, this->frame_buffer + uefi::graphics::frame_buffer_size);
    }

    bool uefi_emulator::impl::read_for_device(const uint64_t address, const std::span<uint8_t> data) const
    {
        return this->is_device_reachable(address, data.size()) && this->emu.try_read_memory(address, data.data(), data.size());
    }

    bool uefi_emulator::impl::write_for_device(const uint64_t address, const std::span<const uint8_t> data)
    {
        if (!this->is_device_reachable(address, data.size()))
        {
            return false;
        }
        this->notice_write({.address = address, .data = std::as_bytes(data), .writer = this->emu.read_instruction_pointer()});
        return this->emu.try_write_memory(address, data.data(), data.size());
    }

    // The area a port receives the disk's answers in, when the system has it receive them.
    void uefi_emulator::impl::post_storage_fis(const size_t index, const uint64_t place, const bool interrupts, const uint32_t done,
                                               const uint32_t address, const uint16_t count)
    {
        namespace reg = uefi::ahci;
        const auto& port = this->storage.ports[index];
        if ((port.command & reg::receives) == 0)
        {
            return;
        }

        std::array<uint8_t, 20> fis{};
        const auto status = static_cast<uint8_t>(port.task_file);
        const auto error = static_cast<uint8_t>(port.task_file >> 8);
        const uint8_t interrupt_bit = interrupts ? 0x40 : 0;
        if (place == reg::bits_fis)
        {
            fis[0] = reg::device_bits;
            fis[1] = interrupt_bit;
            fis[2] = status & 0x77;
            fis[3] = error;
            put(std::span<uint8_t>{fis}, 4, done);
        }
        else
        {
            fis[0] = place == reg::setup_fis ? reg::setup : reg::device_to_host;
            fis[1] = static_cast<uint8_t>(interrupt_bit | (place == reg::setup_fis ? 0x20 : 0));
            fis[2] = place == reg::setup_fis ? static_cast<uint8_t>(status | uefi::ata::data_request) : status;
            fis[3] = error;
            put(std::span<uint8_t>{fis}, 4, (address & 0xFFFFFF) | (uint32_t{0x40} << 24));
            put(std::span<uint8_t>{fis}, 12, count);
            if (place == reg::setup_fis)
            {
                fis[15] = status;
                put(std::span<uint8_t>{fis}, 16, static_cast<uint16_t>(done));
            }
        }

        const auto area = (uint64_t{port.received_high} << 32) | port.received;
        this->write_for_device(area + place, std::span{fis}.first(place == reg::bits_fis ? 8 : fis.size()));
    }

    void uefi_emulator::impl::run_storage_commands(const size_t index)
    {
        namespace reg = uefi::ahci;
        auto& port = this->storage.ports[index];
        while ((port.command & reg::started) != 0 && port.issued != 0 && !port.halted)
        {
            this->run_storage_command(index, static_cast<uint32_t>(std::countr_zero(port.issued)));
        }
    }

    void uefi_emulator::impl::run_storage_command(const size_t index, const uint32_t slot)
    {
        namespace reg = uefi::ahci;
        namespace ata = uefi::ata;
        auto& port = this->storage.ports[index];
        const auto bit = uint32_t{1} << slot;
        const auto list = (uint64_t{port.command_list_high} << 32) | port.command_list;
        const auto header_at = list + uint64_t{slot} * reg::header_size;

        std::array<uint8_t, reg::header_size> header{};
        std::array<uint8_t, 64> fis{};
        const auto readable = this->read_for_device(header_at, header);
        const auto table = get<uint64_t>(std::span<const uint8_t>{header}, 8);
        if (!readable || !this->read_for_device(table, fis) || fis[0] != reg::host_to_device)
        {
            // The list or the table is not memory of the machine: the controller cannot go on with this port.
            port.status |= reg::bus_error;
            port.halted = true;
            return;
        }

        port.command = (port.command & ~reg::current_slot) | (slot << reg::current_slot_shift);
        if ((fis[1] & reg::is_command) == 0)
        {
            // The control register: the disk is held in reset while the bit is set, and answers with its signature
            // when the bit is taken back.
            if ((fis[15] & ata::software_reset) != 0)
            {
                port.resetting = true;
                port.task_file = ata::busy;
            }
            else if (std::exchange(port.resetting, false))
            {
                port.task_file = port.present ? reg::reset_task_file : reg::no_task_file;
                this->post_storage_fis(index, reg::register_fis, false, 0, reg::disk_signature >> 8, reg::disk_signature & 0xFF);
            }
            port.issued &= ~bit;
            return;
        }

        const auto command = fis[2];
        const auto queued = command == ata::read_queued || command == ata::write_queued;
        const auto long_address = queued || command == ata::read_dma_ext || command == ata::write_dma_ext ||
                                  command == ata::write_dma_fua_ext || command == ata::read_sectors_ext ||
                                  command == ata::write_sectors_ext || command == ata::verify_ext;
        const auto first = long_address
                               ? uint64_t{fis[4]} | (uint64_t{fis[5]} << 8) | (uint64_t{fis[6]} << 16) | (uint64_t{fis[8]} << 24) |
                                     (uint64_t{fis[9]} << 32) | (uint64_t{fis[10]} << 40)
                               : uint64_t{fis[4]} | (uint64_t{fis[5]} << 8) | (uint64_t{fis[6]} << 16) | (uint64_t{fis[7] & 0xFU} << 24);
        // A count of 0 means as many as the field can count.
        uint64_t count =
            queued ? uint64_t{fis[3]} | (uint64_t{fis[11]} << 8) : uint64_t{fis[12]} | (long_address ? uint64_t{fis[13]} << 8 : 0);
        if (count == 0)
        {
            count = long_address ? 0x10000 : 0x100;
        }

        // The regions of memory the command's data goes to or comes from, one after the other.
        const auto region_count = get<uint16_t>(std::span<const uint8_t>{header}, 2);
        uint32_t moved{};
        const auto transfer = [&](const std::span<std::byte> data, const bool to_memory) {
            size_t done{};
            for (uint32_t i = 0; i < region_count && done < data.size(); ++i)
            {
                std::array<uint8_t, 16> entry{};
                if (!this->read_for_device(table + reg::first_region + uint64_t{i} * entry.size(), entry))
                {
                    return false;
                }
                const auto address = get<uint64_t>(std::span<const uint8_t>{entry}, 0);
                const auto size =
                    std::min<size_t>(data.size() - done, (get<uint32_t>(std::span<const uint8_t>{entry}, 12) & 0x3FFFFF) + size_t{1});
                const std::span part{reinterpret_cast<uint8_t*>(data.data() + done), size};
                if (to_memory ? !this->write_for_device(address, part) : !this->read_for_device(address, part))
                {
                    return false;
                }
                done += size;
            }
            moved = static_cast<uint32_t>(done);
            return done == data.size();
        };

        const auto place = this->describe_address(this->emu.read_instruction_pointer());
        auto answer = reg::register_fis;
        uint8_t error{};
        switch (command)
        {
        case ata::identify: {
            const auto words = this->identify_disk();
            std::array<std::byte, sizeof(words)> data{};
            std::memcpy(data.data(), words.data(), data.size());
            error = transfer(data, true) ? 0 : ata::aborted;
            answer = reg::setup_fis;
            break;
        }
        case ata::read_dma:
        case ata::read_dma_ext:
        case ata::read_sectors:
        case ata::read_sectors_ext:
        case ata::read_queued: {
            std::vector<std::byte> data(static_cast<size_t>(count * sector_size));
            if (!this->disk || !this->disk->read(first, data))
            {
                // What the host does not hand out is a sector the disk cannot read.
                error = this->note_unreadable_file() ? ata::uncorrectable : ata::aborted;
                break;
            }
            if (!transfer(data, true))
            {
                error = ata::aborted;
                break;
            }
            if (command == ata::read_sectors || command == ata::read_sectors_ext)
            {
                answer = reg::setup_fis;
            }
            for (const auto file : this->disk->owners_of(first, count))
            {
                if (file != this->last_owner_read)
                {
                    this->last_owner_read = file;
                    this->log.print(color::dark_gray, "UEFI: %s read sectors of %s\n", place.c_str(), this->last_owner_read.c_str());
                }
            }
            break;
        }
        case ata::write_dma:
        case ata::write_dma_ext:
        case ata::write_dma_fua_ext:
        case ata::write_sectors:
        case ata::write_sectors_ext:
        case ata::write_queued: {
            std::vector<std::byte> data(static_cast<size_t>(count * sector_size));
            if (!this->disk || first > this->disk->sectors() || count > this->disk->sectors() - first || !transfer(data, false))
            {
                error = ata::aborted;
                break;
            }
            if (!this->exited_boot_services)
            {
                this->note_disk_write(this->emu.read_instruction_pointer(), first, count, 0);
            }
            if (!this->disk->write(first, data))
            {
                error = ata::aborted;
                break;
            }
            if (!this->exited_boot_services)
            {
                break;
            }
            // The first writes are logged each, and then every time their number doubles.
            constexpr uint64_t logged_each = 8;
            const auto writes = ++this->storage.writes;
            if (writes <= logged_each || (writes & (writes - 1)) == 0)
            {
                this->log.print(color::dark_gray, "UEFI: %s wrote %" PRIu64 " sector%s of the disk from sector %" PRIu64 " on%s\n",
                                place.c_str(), count, count == 1 ? "" : "s", first,
                                writes > logged_each ? (", the " + std::to_string(writes) + "th write").c_str() : "");
            }
            break;
        }
        case ata::set_features:
        case ata::flush:
        case ata::flush_ext:
        case ata::verify:
        case ata::verify_ext:
        case ata::idle:
        case ata::idle_immediate:
        case ata::standby:
        case ata::standby_immediate:
        case ata::sleep:
            break;
        case ata::check_power:
            break;
        default:
            error = ata::aborted;
            if (this->storage.unknown_commands.insert(command).second)
            {
                this->log.print(color::dark_gray, "UEFI: %s gave the disk the command 0x%02X, which it does not have\n", place.c_str(),
                                command);
            }
            break;
        }

        put(std::span<uint8_t>{header}, 4, moved);
        this->write_for_device(header_at + 4, std::span{header}.subspan(4, sizeof(uint32_t)));

        if (error != 0)
        {
            // The command stays in the list, and the port takes no other until the system has looked at it.
            port.task_file = uint32_t{ata::ready | ata::seek_complete | ata::failed} | (uint32_t{error} << 8);
            port.status |= reg::register_received | reg::task_file_error;
            port.halted = true;
            this->post_storage_fis(index, reg::register_fis, true);
            return;
        }

        port.task_file = ata::ready | ata::seek_complete;
        port.issued &= ~bit;
        if (queued)
        {
            port.active &= ~bit;
            port.status |= reg::bits_received;
            this->post_storage_fis(index, reg::bits_fis, true, bit);
            return;
        }
        port.status |= answer == reg::setup_fis ? reg::setup_received : reg::register_received;
        // CHECK POWER MODE answers in the count: the disk is active.
        this->post_storage_fis(index, answer, true, moved, 0, command == ata::check_power ? 0xFF : 0);
    }
}
