#include "console/uefi_display_adapter.hpp"
#include "uefi_internal.hpp"
#include "network/uefi_network_card.hpp"
#include "network/uefi_network_files.hpp"

// The devices of the machine that keep to a file of their own (uefi_device.hpp), and what those of them that are
// functions of the PCI bus have there: a configuration space, windows of registers a program can move, and an interrupt
// pin.

namespace sogen
{
    namespace
    {
        bool overlap(const std::pair<uint64_t, uint64_t>& range, const uint64_t address, const uint64_t size)
        {
            return range.first < address + size && address < range.first + range.second;
        }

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
    }

    void uefi_emulator::impl::add_device(std::unique_ptr<uefi_device> device)
    {
        for (const auto& range : device->ports())
        {
            this->device_ports[range.first] = {range.count, device.get()};
        }

        if (auto identity = device->pci())
        {
            this->add_pci_device(*device, std::move(*identity));
        }

        this->devices.push_back(std::move(device));
    }

    // --[ Functions of the PCI bus
    // ]--------------------------------------------------------------------------------------

    uefi_emulator::impl::pci_function& uefi_emulator::impl::add_pci_function(
        const std::string_view name,
        const uefi_device::pci_identity& identity,
        const uint8_t header
    )
    {
        namespace pci = uefi::pci;

        auto& entry = this->pci_functions.emplace_back();
        entry.name = name;
        entry.device = identity.device;
        entry.function = identity.function;

        const std::span<uint8_t> space{entry.space};
        const std::span<uint8_t> writable{entry.writable};

        put(space, pci::vendor_id, identity.vendor);
        put(space, pci::device_id, identity.id);

        entry.space[pci::revision] = identity.revision;
        entry.space[pci::interface] = identity.interface;
        entry.space[pci::subclass] = identity.subclass;
        entry.space[pci::base_class] = identity.base_class;
        entry.space[pci::header_type] = header;

        put(space, pci::subsystem_vendor, identity.subsystem_vendor);
        put(space, pci::subsystem, identity.subsystem);
        put(writable, pci::command, pci::command_bits);

        return entry;
    }

    void uefi_emulator::impl::add_pci_device(uefi_device& device, uefi_device::pci_identity identity)
    {
        namespace pci = uefi::pci;

        const auto name = this->names_of_functions.insert("the configuration of " + std::string{device.name()}).first;
        auto& function = this->add_pci_function(*name, identity, identity.has_siblings ? pci::has_siblings : 0);
        const std::span<uint8_t> space{function.space};
        const std::span<uint8_t> writable{function.writable};
        uint16_t command = pci::master_enabled;

        for (const auto& window : identity.windows)
        {
            const auto place = pci::first_base_register + window.base_register * sizeof(uint32_t);
            const auto kind = window.of_ports ? pci::window_of_ports : window.memory ? pci::window_is_prefetchable : 0;

            put(space, place, window.address | kind);
            put(writable, place, ~(window.size - 1));
            command |= window.of_ports ? pci::ports_enabled : pci::memory_enabled;
        }

        put(space, pci::command, command);

        if (identity.interrupt_line != 0)
        {
            function.space[pci::interrupt_pin] = 1;
            function.writable[pci::interrupt_line] = 0xFF;
        }

        function.writable[pci::cache_line_size] = 0xFF;
        function.writable[pci::latency_timer] = 0xFF;

        if (identity.power_management != 0)
        {
            add_power_management(function, identity.power_management);
        }

        if (identity.messages != 0)
        {
            add_messages(function, identity.messages);
        }

        const auto windows = identity.windows.size();

        this->pci_devices.push_back({
            .device = &device,
            .identity = std::move(identity),
            .windows = std::vector<std::optional<uint64_t>>(windows),
        });

        this->place_pci_windows();
    }

    uefi_emulator::impl::pci_function* uefi_emulator::impl::find_pci_function(
        const uint8_t device,
        const uint8_t function
    )
    {
        const auto found = std::ranges::find_if(this->pci_functions, [&](const pci_function& entry) {
            return entry.device == device && entry.function == function;
        });

        return found == this->pci_functions.end() ? nullptr : &*found;
    }

    pci_connection uefi_emulator::impl::connect_pci_device(const uint8_t device, const uint8_t function)
    {
        const auto masters_the_bus = [this, device, function] {
            const auto* entry = this->find_pci_function(device, function);
            return entry && entry->masters_bus();
        };

        return {
            .masters_bus = masters_the_bus,
            .read_memory = [this, masters_the_bus](
                               const uint64_t address, const std::span<uint8_t> data
                           ) { return masters_the_bus() && this->read_for_device(address, data); },
            .write_memory = [this, masters_the_bus](
                                const uint64_t address, const std::span<const uint8_t> data
                            ) { return masters_the_bus() && this->write_for_device(address, data); },
            .set_interrupt =
                [this, device, function](const uint32_t reasons, const uint32_t again) {
                    for (auto& entry : this->pci_devices)
                    {
                        if (entry.identity.device == device && entry.identity.function == function)
                        {
                            entry.reasons = reasons;
                        }
                    }

                    if (auto* entry = this->find_pci_function(device, function))
                    {
                        entry->reported &= ~again;
                    }

                    this->update_pci_interrupts();
                },
            .now = [this] { return this->machine_time(); },
            .log = [this](const std::string& text) { this->log.print(color::dark_gray, "UEFI: %s\n", text.c_str()); },
        };
    }

    void uefi_emulator::impl::place_registers()
    {
        if (this->pci_placement_is_stale)
        {
            this->place_pci_windows();
        }
    }

    void uefi_emulator::impl::forget_places()
    {
        for (const auto& [address, size] : std::exchange(this->unanswered, {}))
        {
            this->memory.release_mmio(address, static_cast<size_t>(size));
        }

        for (auto& device : this->pci_devices)
        {
            for (size_t i = 0; i < device.windows.size(); ++i)
            {
                this->map_pci_window(device, i, std::nullopt);
            }
        }
    }

    std::array<std::pair<uint64_t, uint64_t>, 2> uefi_emulator::impl::memory_of_bus() const
    {
        namespace pci = uefi::pci;

        return {
            std::pair{this->pci_memory_base, pci::configuration_memory - 1},
            std::pair{pci::configuration_memory + pci::configuration_memory_size, pci::memory_window_top},
        };
    }

    bool uefi_emulator::impl::is_window_of_bus(const uint64_t base, const uint64_t size) const
    {
        return std::ranges::any_of(this->memory_of_bus(), [&](const auto& range) {
            return base >= range.first && base + size - 1 <= range.second;
        });
    }

    void uefi_emulator::impl::place_pci_windows()
    {
        namespace pci = uefi::pci;

        this->pci_placement_is_stale = false;

        for (auto& device : this->pci_devices)
        {
            const auto& function = *this->find_pci_function(device.identity.device, device.identity.function);
            const std::span<const uint8_t> space{function.space};

            for (size_t i = 0; i < device.windows.size(); ++i)
            {
                const auto& window = device.identity.windows[i];

                const auto base = uint64_t{
                    get<uint32_t>(space, pci::first_base_register + window.base_register * sizeof(uint32_t))
                        & ~(window.size - 1),
                };

                const auto enabled = function.is_on()
                    && (function.command() & (window.of_ports ? pci::ports_enabled : pci::memory_enabled)) != 0;

                const auto fits = window.of_ports ? base != 0 && base + window.size - 1 <= 0xFFFF
                                                  : this->is_window_of_bus(base, window.size);

                this->map_pci_window(device, i, enabled && fits ? std::optional{base} : std::nullopt);
            }
        }
    }

    void uefi_emulator::impl::map_pci_window(
        pci_device& device,
        const size_t window,
        const std::optional<uint64_t> address
    )
    {
        auto& placed = device.windows[window];

        if (address == placed)
        {
            return;
        }

        const auto& range = device.identity.windows[window];
        const auto pages = std::max<uint64_t>(range.size, uefi::page_size);

        if (placed && range.memory)
        {
            this->memory.release_memory(*placed, range.size);
        }
        else if (placed && !range.of_ports)
        {
            this->unmap_registers(*placed & ~(pages - 1));
        }

        placed = address;

        if (!address || range.of_ports)
        {
            return;
        }

        if (range.memory)
        {
            this->take_back_unanswered(*address, range.size);

            if (!this->memory.allocate_host_memory(*address, range.size, range.memory, memory_permission::read_write))
            {
                throw std::runtime_error(
                    "The memory of " + std::string{device.device->name()} + " cannot be put on the bus"
                );
            }

            return;
        }

        // A window smaller than a page answers in its part of it. An access of eight bytes is two of four.
        const auto first = *address & (pages - 1);

        const auto inside = [first, size = range.size](const uint64_t offset, const size_t length) {
            return offset >= first && offset - first + length <= size;
        };

        auto* target = device.device;

        this->map_registers(
            *address - first,
            pages,
            [this, target, window, first, inside](const uint64_t offset, void* data, const size_t length) {
                std::memset(data, 0xFF, length);

                for (size_t done = 0; done < length; done += sizeof(uint32_t))
                {
                    const auto size = std::min(length - done, sizeof(uint32_t));

                    if (!inside(offset + done, size))
                    {
                        continue;
                    }

                    const auto at = static_cast<uint32_t>(offset + done - first);
                    const auto value = target->read_window(window, at, size);

                    std::memcpy(static_cast<uint8_t*>(data) + done, &value, size);
                    this->note_device_access(target->name(), at, false, value);
                }

                this->settle_after_access();
            },
            [this, target, window, first, inside](const uint64_t offset, const void* data, const size_t length) {
                for (size_t done = 0; done < length; done += sizeof(uint32_t))
                {
                    const auto size = std::min(length - done, sizeof(uint32_t));

                    if (!inside(offset + done, size))
                    {
                        continue;
                    }

                    uint32_t value{};
                    std::memcpy(&value, static_cast<const uint8_t*>(data) + done, size);

                    const auto at = static_cast<uint32_t>(offset + done - first);
                    this->note_device_access(target->name(), at, true, value);
                    target->write_window(window, at, size, value);
                }

                this->settle_after_access();
            }
        );
    }

    std::tuple<uefi_device*, size_t, uint32_t> uefi_emulator::impl::pci_window_at(const uint16_t port) const
    {
        for (const auto& device : this->pci_devices)
        {
            for (size_t i = 0; i < device.windows.size(); ++i)
            {
                const auto& range = device.identity.windows[i];

                if (range.of_ports && device.windows[i] && port >= *device.windows[i]
                    && port - *device.windows[i] < range.size)
                {
                    return {device.device, i, static_cast<uint32_t>(port - *device.windows[i])};
                }
            }
        }

        return {};
    }

    void uefi_emulator::impl::update_pci_interrupts()
    {
        for (const auto& device : this->pci_devices)
        {
            this->report_of_function(
                *this->find_pci_function(device.identity.device, device.identity.function),
                device.reasons,
                device.identity.interrupt_line
            );
        }

        this->lead_pins_to_legacy_controllers();
    }

    // --[ The memory, as a device reaches it
    // ]----------------------------------------------------------------------------

    bool uefi_emulator::impl::is_device_reachable(const uint64_t address, const uint64_t size) const
    {
        const auto within = [&](const uint64_t base, const uint64_t end) {
            return address >= base && address <= end && size <= end - address;
        };

        const auto display = this->display_memory_on_bus();

        return within(0, this->ram_top) || (display && within(display->first, display->first + display->second));
    }

    bool uefi_emulator::impl::read_for_device(const uint64_t address, const std::span<uint8_t> data) const
    {
        return this->is_device_reachable(address, data.size())
            && this->emu.try_read_memory(address, data.data(), data.size());
    }

    bool uefi_emulator::impl::write_for_device(const uint64_t address, const std::span<const uint8_t> data)
    {
        if (!this->is_device_reachable(address, data.size()))
        {
            return false;
        }

        this->notice_write(
            {.address = address, .data = std::as_bytes(data), .writer = this->emu.read_instruction_pointer()}
        );

        return this->emu.try_write_memory(address, data.data(), data.size());
    }

    // --[ Ports and registers
    // ]---------------------------------------------------------------------------------------------

    std::pair<uefi_device*, uint16_t> uefi_emulator::impl::device_at(const uint16_t port) const
    {
        const auto behind = this->device_ports.upper_bound(port);

        if (behind == this->device_ports.begin())
        {
            return {};
        }

        const auto& [first, range] = *std::prev(behind);
        const auto offset = static_cast<uint16_t>(port - first);

        return offset < range.first ? std::pair{range.second, offset} : std::pair<uefi_device*, uint16_t>{};
    }

    void uefi_emulator::impl::take_back_unanswered(const uint64_t address, const uint64_t size)
    {
        std::erase_if(this->unanswered, [&](const auto& range) {
            const auto taken = overlap(range, address, size);

            if (taken)
            {
                this->memory.release_mmio(range.first, static_cast<size_t>(range.second));
            }

            return taken;
        });
    }

    std::optional<std::pair<uint64_t, uint64_t>> uefi_emulator::impl::display_memory_on_bus() const
    {
        const auto place = std::ranges::find(this->pci_devices, this->adapter, &pci_device::device);
        const auto is_there = place != this->pci_devices.end() && place->windows.front();

        return is_there ? std::optional{std::pair{*place->windows.front(), uint64_t{this->adapter->memory().size()}}}
                        : std::nullopt;
    }

    void uefi_emulator::impl::map_registers(
        const uint64_t address,
        const uint64_t size,
        register_read read,
        register_write write
    )
    {
        this->take_back_unanswered(address, size);
        this->memory.allocate_mmio(address, static_cast<size_t>(size), std::move(read), std::move(write));
        this->register_ranges[address] = size;
    }

    void uefi_emulator::impl::unmap_registers(const uint64_t address)
    {
        const auto range = this->register_ranges.extract(address);
        this->memory.release_mmio(address, static_cast<size_t>(range.mapped()));
    }

    bool uefi_emulator::impl::leave_unanswered(const uint64_t address)
    {
        // The processor has 40 bits for an address (CPUID 8000_0008h).
        constexpr uint64_t highest = uint64_t{1} << 40;
        constexpr size_t most_ranges = 0x4000;

        if (address < this->ram_top || address >= highest || this->unanswered.size() >= most_ranges)
        {
            return false;
        }

        const auto is_free = [this](const uint64_t base, const uint64_t size) {
            const auto taken = [&](const auto& range) {
                return overlap(range, base, size);
            };

            const auto display = this->display_memory_on_bus();

            return base >= this->ram_top && !(display && overlap(*display, base, size))
                && std::ranges::none_of(this->register_ranges, taken) && std::ranges::none_of(this->unanswered, taken);
        };

        constexpr uint64_t megabyte = 0x100000;
        auto size = megabyte;

        if (!is_free(address & ~(size - 1), size))
        {
            size = uefi::page_size;
        }

        this->map_unanswered(address & ~(size - 1), size);

        return true;
    }

    void uefi_emulator::impl::map_unanswered(const uint64_t address, const uint64_t size)
    {
        this->memory.allocate_mmio(
            address,
            static_cast<size_t>(size),
            [](const uint64_t, void* data, const size_t length) { std::memset(data, 0xFF, length); },
            [](const uint64_t, const void*, const size_t) {}
        );

        this->unanswered[address] = size;
    }

    void uefi_emulator::impl::settle_network()
    {
        const auto boots = this->settings.network_boot || this->settings.http_boot;
        this->settings.network_boot = boots;

        if (this->starts_from_disk() && (boots || this->settings.disk_image.empty()))
        {
            throw std::runtime_error(
                boots ? "A machine that starts from the network is given an EFI image, and no disk"
                      : "There is nothing to start: neither an EFI image nor a disk"
            );
        }

        this->settings.network_files = uefi::shared_directory(this->settings);
        this->settings.network |= !this->settings.network_files.empty();

        if (boots && this->image_on_network().empty())
        {
            throw std::runtime_error(
                utf8_path_string(this->settings.image) + " is not among the files the network hands out, "
                + utf8_path_string(this->settings.network_files)
            );
        }
    }

    std::string uefi_emulator::impl::image_on_network() const
    {
        if (!this->settings.network_boot)
        {
            return {};
        }

        const auto image = std::filesystem::absolute(this->settings.image).lexically_normal();
        const auto inside = image.lexically_relative(this->settings.network_files);
        const auto path = inside.empty() || *inside.begin() == ".." ? std::u8string{} : inside.generic_u8string();

        return {path.begin(), path.end()};
    }

    void uefi_emulator::impl::add_devices()
    {
        this->add_legacy_devices();
        this->add_storage_controller();
        this->add_display_adapter();

        if (this->settings.network)
        {
            uefi::virtual_lan::host network{
                .log = [this](
                           const std::string& text
                       ) { this->log.print(color::cyan, "UEFI: the network: %s\n", text.c_str()); },
                .time_of_day =
                    [this](const uint64_t now) {
                        const auto time = this->started.time_since_epoch() + std::chrono::nanoseconds{now};

                        return static_cast<uint64_t>(
                            std::chrono::duration_cast<std::chrono::nanoseconds>(time).count()
                        );
                    },
                .page =
                    [files = this->settings.network_files](const std::string_view server, const std::string_view path) {
                        auto page = uefi::page_of(files, server, path);
                        return page ? page : uefi::known_page(server, path);
                    },
            };

            if (!this->settings.network_files.empty())
            {
                network.file = [files = this->settings.network_files](const std::string_view path) {
                    return uefi::read_shared_file(files, path);
                };
            }

            network.boot_file = this->image_on_network();

            this->add_device(
                std::make_unique<network_card>(
                    this->connect_pci_device(network_card::pci_device, 0), std::move(network)
                )
            );
        }
    }
}
