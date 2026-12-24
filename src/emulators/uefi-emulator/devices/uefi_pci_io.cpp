#include "../uefi_internal.hpp"

#include <algorithm>

// The PCI bus as the firmware hands it to drivers (UEFI 2.10, chapter 14): the root bridge, and for each function of
// the bus the protocol its driver reaches the configuration space and the registers of the device by.

namespace sogen
{
    namespace
    {
        namespace pci = uefi::pci;
        namespace io = uefi::pci_io;

        // What a width says: how much is moved at a time, and whether the device or the buffer stays where it is.
        struct access_width
        {
            uint64_t size{};
            bool device_stays{};
            bool buffer_stays{};

            uint64_t span(const uint64_t count) const
            {
                constexpr auto most = uint64_t{1} << 32;
                return this->device_stays ? this->size : std::min(count, most) * this->size;
            }
        };

        std::optional<access_width> width_of(const uint32_t width)
        {
            constexpr uint32_t sizes = 4;
            constexpr uint32_t kinds = 3;

            if (width >= sizes * kinds)
            {
                return std::nullopt;
            }

            return access_width{
                .size = uint64_t{1} << (width % sizes),
                .device_stays = width / sizes == 1,
                .buffer_stays = width / sizes == 2,
            };
        }

        bool is_plain(const uint32_t width)
        {
            return width < 4;
        }

        struct base_register
        {
            uint64_t address{};
            uint64_t size{};
            bool of_ports{};
            bool answers{};
        };

        // The registers behind a base address register, as large as the bits of it that can be written make them.
        std::optional<base_register> registers_behind(
            const uefi_emulator::impl::pci_function& function,
            const uint64_t index
        )
        {
            constexpr uint64_t registers = 6;
            constexpr size_t first = 0x10;
            constexpr uint32_t of_ports = 0x1;
            constexpr uint32_t of_64_bits = 0x4;

            if (index >= registers)
            {
                return std::nullopt;
            }

            const auto part = [&](const auto& bytes, const uint64_t which) {
                uint32_t value{};

                if (which < registers)
                {
                    std::memcpy(&value, bytes.data() + first + which * sizeof(value), sizeof(value));
                }

                return value;
            };

            const auto low = part(function.space, index);
            const auto is_wide = (low & (of_ports | of_64_bits)) == of_64_bits;
            const uint64_t kind_bits = (low & of_ports) != 0 ? 0x3 : 0xF;

            const uint64_t mask = (part(function.writable, index)
                                   | (is_wide ? uint64_t{part(function.writable, index + 1)} << 32 : 0))
                & ~kind_bits;

            if (mask == 0)
            {
                return std::nullopt;
            }

            uint16_t command{};
            std::memcpy(&command, function.space.data() + pci::command, sizeof(command));

            return base_register{
                .address = (low & ~kind_bits) | (is_wide ? uint64_t{part(function.space, index + 1)} << 32 : 0),
                .size = mask & (0 - mask),
                .of_ports = (low & of_ports) != 0,
                .answers = (command & ((low & of_ports) != 0 ? pci::ports_enabled : pci::memory_enabled)) != 0,
            };
        }

        std::vector<uint8_t> describe_range(
            const uint8_t kind,
            const uint64_t first,
            const uint64_t size,
            const uint64_t granularity
        )
        {
            std::vector<uint8_t> data{0x8A, 0x2B, 0x00, kind, 0x00, 0x00};

            for (const auto value : {granularity, first, first + size - 1, uint64_t{0}, size})
            {
                for (size_t i = 0; i < sizeof(value); ++i)
                {
                    data.push_back(static_cast<uint8_t>(value >> (8 * i)));
                }
            }

            return data;
        }

        constexpr std::array<uint8_t, 2> end_of_ranges{0x79, 0x00};
        constexpr uint8_t range_of_memory = 0;
        constexpr uint8_t range_of_ports = 1;
        constexpr uint8_t range_of_buses = 2;
    }

    // --[ One access of the bus
    // ]---------------------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::access_bus(
        const bus_space space,
        const uint64_t address,
        const uint64_t size,
        const std::optional<uint64_t> written
    )
    {
        const auto nothing = ~uint64_t{0} >> (64 - 8 * size);

        if (space == bus_space::memory)
        {
            const auto answers = [&](const auto& range) {
                return address >= range.first && address + size <= range.first + range.second;
            };

            const auto display = this->display_memory_on_bus();

            if (!(display && answers(*display)) && std::ranges::none_of(this->register_ranges, answers))
            {
                return nothing;
            }

            uint64_t value = written.value_or(0);

            if (written)
            {
                this->emu.write_memory(address, &value, static_cast<size_t>(size));
            }
            else
            {
                this->emu.read_memory(address, &value, static_cast<size_t>(size));
            }

            return value;
        }

        if (space == bus_space::configuration)
        {
            const auto value = this->access_configuration(address, static_cast<size_t>(size), written);

            this->place_registers();

            return value;
        }

        // Ports are of 32 bits at the most.
        if (size > sizeof(uint32_t))
        {
            const auto half = size / 2;

            const auto low = this->access_bus(
                space, address, half, written ? std::optional{*written & 0xFFFFFFFF} : std::nullopt
            );

            const auto high = this->access_bus(
                space, address + half, half, written ? std::optional{*written >> 32} : std::nullopt
            );

            return low | high << 32;
        }

        const auto port = static_cast<uint16_t>(address);
        auto value = nothing;

        if (written)
        {
            this->write_port(port, static_cast<size_t>(size), static_cast<uint32_t>(*written));
        }
        else
        {
            value = this->read_port(port, static_cast<size_t>(size));
        }

        this->place_registers();

        return value;
    }

    uefi::status uefi_emulator::impl::move_on_bus(
        const bus_space space,
        const uint32_t width,
        uint64_t address,
        const uint64_t count,
        uint64_t buffer,
        const bool writes
    )
    {
        const auto unit = width_of(width);

        if (!unit || buffer == 0 || count > this->ram_top)
        {
            return uefi::invalid_parameter;
        }

        for (uint64_t i = 0; i < count; ++i)
        {
            uint64_t value{};

            if (writes)
            {
                this->read_memory(buffer, &value, static_cast<size_t>(unit->size));
                this->access_bus(space, address, unit->size, value);
            }
            else
            {
                value = this->access_bus(space, address, unit->size);
                this->write_memory(buffer, &value, static_cast<size_t>(unit->size));
            }

            address += unit->device_stays ? 0 : unit->size;
            buffer += unit->buffer_stays ? 0 : unit->size;
        }

        return uefi::success;
    }

    // Looks at a register until it has the value that is waited for, or the time is over, which is counted in 100 ns.
    uefi::status uefi_emulator::impl::poll_bus(
        call& c,
        const bus_space space,
        const uint64_t address,
        const size_t first_argument
    )
    {
        const auto width = c.arg<uint32_t>(1);
        const auto result = c.arg(first_argument + 3);

        if (!is_plain(width) || result == 0)
        {
            return uefi::invalid_parameter;
        }

        const auto delay = c.arg(first_argument + 2);

        const auto looks = [&] {
            const auto value = this->access_bus(space, address, width_of(width)->size);
            this->write<uint64_t>(result, value);

            return (value & c.arg(first_argument)) == c.arg(first_argument + 1);
        };

        if (looks() || delay == 0)
        {
            return uefi::success;
        }

        constexpr uint64_t longest = uint64_t{1} << 54;
        constexpr size_t most_looks = 1'000'000;

        const auto until = this->clock + std::min(delay, longest);
        auto found = false;

        for (size_t i = 0; i < most_looks && !found && this->clock < until && !this->should_stop; ++i)
        {
            this->advance_clock_to_next_work(until);
            found = looks();
        }

        this->fire_due_timers();

        const auto status = found ? uefi::success : uefi::timeout;

        c.deferred = true;
        this->run_notifications({answer{status}});

        return status;
    }

    uefi::status uefi_emulator::impl::copy_on_bus(
        const uint32_t width,
        const uint64_t to,
        const uint64_t from,
        const uint64_t count
    )
    {
        if (!is_plain(width))
        {
            return uefi::invalid_parameter;
        }

        const auto size = width_of(width)->size;
        std::vector<uint64_t> values(static_cast<size_t>(count));

        for (uint64_t i = 0; i < count; ++i)
        {
            values[static_cast<size_t>(i)] = this->access_bus(bus_space::memory, from + i * size, size);
        }

        for (uint64_t i = 0; i < count; ++i)
        {
            this->access_bus(bus_space::memory, to + i * size, size, values[static_cast<size_t>(i)]);
        }

        return uefi::success;
    }

    // --[ Memory a device reads and writes
    // ]----------------------------------------------------------------------------

    // The devices of the machine reach all of its memory at the addresses the processor has for it.
    void uefi_emulator::impl::add_bus_memory_services(
        std::map<std::string_view, handler>& handlers,
        const uint32_t operations
    )
    {
        static constexpr auto no_mapping = ~uint64_t{0};

        handlers["Map"] = [this, operations](call& c) {
            const auto wanted = c.arg<uint32_t>(1);

            if (wanted >= operations || c.arg(2) == 0 || c.arg(3) == 0 || c.arg(4) == 0 || c.arg(5) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(c.arg(4), c.arg(2));
            this->write<uint64_t>(c.arg(5), no_mapping);

            return uefi::success;
        };

        handlers["Unmap"] = [](call& c) {
            return c.arg(1) == no_mapping ? uefi::success : uefi::invalid_parameter;
        };

        handlers["AllocateBuffer"] = [this](call& c) {
            const auto type = static_cast<uefi::memory_type>(c.arg<uint32_t>(2));
            const auto pages = c.arg(3);

            if ((type != uefi::boot_services_data && type != uefi::runtime_services_data) || c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }

            if ((c.arg(5) & ~(io::write_combined | io::cached | io::dual_address)) != 0)
            {
                return uefi::unsupported;
            }

            const auto address = pages != 0 ? this->allocate_pages(type, pages) : 0;

            if (address == 0)
            {
                return uefi::out_of_resources;
            }

            this->bus_buffers[address] = pages;
            this->write<uint64_t>(c.arg(4), address);

            return uefi::success;
        };

        handlers["FreeBuffer"] = [this](call& c) {
            const auto buffer = this->bus_buffers.find(c.arg(2));

            if (buffer == this->bus_buffers.end() || buffer->second != c.arg(1))
            {
                return uefi::invalid_parameter;
            }

            this->free_pages(buffer->first, buffer->second);
            this->bus_buffers.erase(buffer);

            return uefi::success;
        };

        handlers["Flush"] = [](call&) {
            return uefi::success;
        };
    }

    // --[ The root bridge
    // ]---------------------------------------------------------------------------------------------

    uint64_t uefi_emulator::impl::add_bus_path(
        const std::optional<std::pair<uint8_t, uint8_t>> function,
        const std::span<const uint8_t> behind
    )
    {
        std::vector<uint8_t> path{};
        constexpr std::array<uint8_t, 8> root{0xD0, 0x41, 0x03, 0x0A, 0x00, 0x00, 0x00, 0x00};

        uefi::put_node(path, uefi::device_path::type_acpi, uefi::device_path::subtype_acpi, root);

        if (function)
        {
            const std::array<uint8_t, 2> place{function->second, function->first};
            uefi::put_node(path, uefi::device_path::type_hardware, uefi::device_path::subtype_pci, place);
        }

        path.insert(path.end(), behind.begin(), behind.end());
        uefi::put_node(path, uefi::device_path::type_end, uefi::device_path::subtype_end_entire, {});

        const auto address = this->allocate_firmware(path.size());
        this->write_memory(address, path.data(), path.size());

        return address;
    }

    void uefi_emulator::impl::build_root_bridge()
    {
        std::map<std::string_view, handler> handlers{};

        // Memory is that of the devices alone, and ports are all there are.
        const auto is_within = [this](const bus_space space, const uint64_t address, const uint64_t size) {
            const auto first = space == bus_space::memory ? this->pci_memory_base : 0;
            const auto last = space == bus_space::memory ? pci::memory_window_top : 0xFFFF;

            return address >= first && address <= last && size - 1 <= last - address;
        };

        const auto moves = [this, is_within](const bus_space space, const bool writes) -> handler {
            return [this, is_within, space, writes](call& c) {
                const auto unit = width_of(c.arg<uint32_t>(1));

                if (!unit)
                {
                    return uefi::invalid_parameter;
                }

                if (c.arg(3) != 0 && !is_within(space, c.arg(2), unit->span(c.arg(3))))
                {
                    return uefi::unsupported;
                }

                return this->move_on_bus(space, c.arg<uint32_t>(1), c.arg(2), c.arg(3), c.arg(4), writes);
            };
        };

        const auto polls = [this, is_within](const bus_space space) -> handler {
            return [this, is_within, space](call& c) {
                const auto unit = width_of(c.arg<uint32_t>(1));

                if (unit && !is_within(space, c.arg(2), unit->size))
                {
                    return uefi::unsupported;
                }

                return this->poll_bus(c, space, c.arg(2), 3);
            };
        };

        handlers["PollMem"] = polls(bus_space::memory);
        handlers["PollIo"] = polls(bus_space::ports);
        handlers["Mem.Read"] = moves(bus_space::memory, false);
        handlers["Mem.Write"] = moves(bus_space::memory, true);
        handlers["Io.Read"] = moves(bus_space::ports, false);
        handlers["Io.Write"] = moves(bus_space::ports, true);

        const auto configures = [this](const bool writes) -> handler {
            return [this, writes](call& c) {
                // The bus, the device, the function and the register are a byte each, and a register behind the first
                // 256 has a field of its own.
                const auto place = c.arg(2);
                const auto unit = width_of(c.arg<uint32_t>(1));

                if (!unit)
                {
                    return uefi::invalid_parameter;
                }

                const auto offset = place >> 32 != 0 ? place >> 32 : place & 0xFF;
                const auto device = place >> 16 & 0xFF;
                const auto function = place >> 8 & 0xFF;

                if (offset + unit->span(c.arg(3)) > pci::extended_configuration_size || device > 0x1F || function > 7)
                {
                    return uefi::unsupported;
                }

                const auto address = (place >> 24 & 0xFF) << 20 | device << 15 | function << 12 | offset;

                return this->move_on_bus(
                    bus_space::configuration, c.arg<uint32_t>(1), address, c.arg(3), c.arg(4), writes
                );
            };
        };

        handlers["Pci.Read"] = configures(false);
        handlers["Pci.Write"] = configures(true);

        handlers["CopyMem"] = [this, is_within](call& c) {
            const auto unit = width_of(c.arg<uint32_t>(1));
            const auto count = c.arg(4);

            if (!unit || !is_plain(c.arg<uint32_t>(1)))
            {
                return uefi::invalid_parameter;
            }

            if (count != 0
                && (!is_within(bus_space::memory, c.arg(2), unit->span(count))
                    || !is_within(bus_space::memory, c.arg(3), unit->span(count))))
            {
                return uefi::unsupported;
            }

            return this->copy_on_bus(c.arg<uint32_t>(1), c.arg(2), c.arg(3), count);
        };

        constexpr uint32_t operations = 6;

        this->add_bus_memory_services(handlers, operations);

        handlers["GetAttributes"] = [this](call& c) {
            if (c.arg(1) == 0 && c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            for (const auto place : {c.arg(1), c.arg(2)})
            {
                if (place != 0)
                {
                    this->write<uint64_t>(place, io::dual_address);
                }
            }

            return uefi::success;
        };

        handlers["SetAttributes"] = [](call& c) {
            return (c.arg(1) & ~io::dual_address) != 0 ? uefi::unsupported : uefi::success;
        };

        auto ranges = describe_range(range_of_buses, 0, 0x100, 0);

        const auto add = [&ranges](const std::vector<uint8_t>& range) {
            ranges.insert(ranges.end(), range.begin(), range.end());
        };

        add(describe_range(range_of_ports, 0, 0x10000, 0));

        for (const auto& [first, last] : this->memory_of_bus())
        {
            add(describe_range(range_of_memory, first, last + 1 - first, 32));
        }

        ranges.insert(ranges.end(), end_of_ranges.begin(), end_of_ranges.end());

        const auto resources = this->allocate_firmware(ranges.size());
        this->write_memory(resources, ranges.data(), ranges.size());

        handlers["Configuration"] = [this, resources](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(c.arg(1), resources);

            return uefi::success;
        };

        namespace bridge = uefi::pci_root_bridge_io;

        const auto protocol = this->allocate_firmware(bridge::size);
        this->fill_table(protocol, bridge::first_service, "PciRootBridgeIo", bridge::names, handlers);

        uint64_t handle{};
        this->install_protocol(handle, uefi::guids::device_path, this->add_bus_path(std::nullopt));
        this->install_protocol(handle, uefi::guids::pci_root_bridge_io, protocol);
    }

    // --[ The functions of the bus
    // ]------------------------------------------------------------------------------------

    uefi_emulator::impl::pci_function* uefi_emulator::impl::function_of(const uint64_t protocol)
    {
        const auto place = this->pci_protocols.find(protocol);

        if (place == this->pci_protocols.end())
        {
            return nullptr;
        }

        const auto found = std::ranges::find_if(this->pci_functions, [&](const pci_function& entry) {
            return std::pair{entry.device, entry.function} == place->second;
        });

        return found == this->pci_functions.end() ? nullptr : &*found;
    }

    void uefi_emulator::impl::build_pci_protocols()
    {
        this->build_root_bridge();

        using function_handler = std::function<uefi::status(call&, const pci_function&)>;

        const auto on_function = [this](function_handler function) -> handler {
            return [this, function = std::move(function)](call& c) {
                const auto* found = this->function_of(c.arg(0));
                return found != nullptr ? function(c, *found) : uefi::invalid_parameter;
            };
        };

        // The address of what is so far into the registers behind a base address register, or any address where there
        // is to be no such register.
        const auto place_in = [](const pci_function& function,
                                 const bus_space space,
                                 const uint64_t index,
                                 const uint64_t offset,
                                 const uint64_t size) -> std::optional<uint64_t> {
            constexpr uint64_t no_register = 0xFF;

            if (index == no_register)
            {
                return offset;
            }

            const auto range = registers_behind(function, index);

            if (!range || range->of_ports != (space == bus_space::ports) || offset > range->size
                || size > range->size - offset)
            {
                return std::nullopt;
            }

            return range->address + offset;
        };

        std::map<std::string_view, handler> handlers{};

        const auto moves = [&](const bus_space space, const bool writes) {
            return on_function([this, place_in, space, writes](call& c, const pci_function& function) {
                const auto unit = width_of(c.arg<uint32_t>(1));

                if (!unit || c.arg(5) == 0)
                {
                    return uefi::invalid_parameter;
                }

                const auto address = place_in(function, space, c.arg<uint8_t>(2), c.arg(3), unit->span(c.arg(4)));

                return address ? this->move_on_bus(space, c.arg<uint32_t>(1), *address, c.arg(4), c.arg(5), writes)
                               : uefi::unsupported;
            });
        };

        const auto polls = [&](const bus_space space) {
            return on_function([this, place_in, space](call& c, const pci_function& function) {
                const auto unit = width_of(c.arg<uint32_t>(1));
                const auto address = place_in(function, space, c.arg<uint8_t>(2), c.arg(3), unit ? unit->size : 0);

                return address ? this->poll_bus(c, space, *address, 4) : uefi::unsupported;
            });
        };

        const auto configures = [&](const bool writes) {
            return on_function([this, writes](call& c, const pci_function& function) {
                const auto unit = width_of(c.arg<uint32_t>(1));

                if (!unit || c.arg(4) == 0)
                {
                    return uefi::invalid_parameter;
                }

                const auto offset = c.arg<uint32_t>(2);

                if (offset + unit->span(c.arg(3)) > pci::extended_configuration_size)
                {
                    return uefi::unsupported;
                }

                const auto address = uint64_t{function.device} << 15 | uint64_t{function.function} << 12 | offset;

                return this->move_on_bus(
                    bus_space::configuration, c.arg<uint32_t>(1), address, c.arg(3), c.arg(4), writes
                );
            });
        };

        handlers["PollMem"] = polls(bus_space::memory);
        handlers["PollIo"] = polls(bus_space::ports);
        handlers["Mem.Read"] = moves(bus_space::memory, false);
        handlers["Mem.Write"] = moves(bus_space::memory, true);
        handlers["Io.Read"] = moves(bus_space::ports, false);
        handlers["Io.Write"] = moves(bus_space::ports, true);
        handlers["Pci.Read"] = configures(false);
        handlers["Pci.Write"] = configures(true);

        handlers["CopyMem"] = on_function([this, place_in](call& c, const pci_function& function) {
            if (!is_plain(c.arg<uint32_t>(1)))
            {
                return uefi::invalid_parameter;
            }

            const auto size = width_of(c.arg<uint32_t>(1))->span(c.arg(6));
            const auto to = place_in(function, bus_space::memory, c.arg<uint8_t>(2), c.arg(3), size);
            const auto from = place_in(function, bus_space::memory, c.arg<uint8_t>(4), c.arg(5), size);

            return to && from ? this->copy_on_bus(c.arg<uint32_t>(1), *to, *from, c.arg(6)) : uefi::unsupported;
        });

        constexpr uint32_t operations = 3;

        this->add_bus_memory_services(handlers, operations);

        handlers["GetLocation"] = on_function([this](call& c, const pci_function& function) {
            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(3) == 0 || c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint64_t>(c.arg(1), 0);
            this->write<uint64_t>(c.arg(2), 0);
            this->write<uint64_t>(c.arg(3), function.device);
            this->write<uint64_t>(c.arg(4), function.function);

            return uefi::success;
        });

        // Ports, memory and mastering the bus are three bits of the command register, here eight places further up.
        handlers["Attributes"] = on_function([this](call& c, const pci_function& function) {
            enum operation : uint32_t
            {
                get,
                set,
                enable,
                disable,
                supported,
            };

            constexpr uint32_t command_shift = 8;
            constexpr uint64_t command_bits = pci::ports_enabled | pci::memory_enabled | pci::master_enabled;

            const auto wanted = c.arg<uint32_t>(1);
            const auto attributes = c.arg(2);
            const auto result = c.arg(3);

            if (wanted > supported || ((wanted == get || wanted == supported) && result == 0))
            {
                return uefi::invalid_parameter;
            }

            const auto command_of = [](const auto& bytes) {
                uint16_t value{};
                std::memcpy(&value, bytes.data() + pci::command, sizeof(value));

                return value;
            };

            const auto all = (command_of(function.writable) & command_bits) << command_shift | io::dual_address;
            const auto command = command_of(function.space);
            const auto now = (command & command_bits) << command_shift | io::dual_address;

            if (wanted == get || wanted == supported)
            {
                this->write<uint64_t>(result, wanted == get ? now : all);
                return uefi::success;
            }

            if ((attributes & ~all) != 0)
            {
                return uefi::unsupported;
            }

            const auto next = wanted == set ? attributes : wanted == enable ? now | attributes : now & ~attributes;
            const auto place = uint64_t{function.device} << 15 | uint64_t{function.function} << 12 | pci::command;

            this->access_bus(
                bus_space::configuration,
                place,
                sizeof(uint16_t),
                (command & ~command_bits) | (next >> command_shift & command_bits)
            );

            if (result != 0)
            {
                this->write<uint64_t>(result, next);
            }

            return uefi::success;
        });

        handlers["GetBarAttributes"] = on_function([this](call& c, const pci_function& function) {
            if (c.arg(2) == 0 && c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto range = registers_behind(function, c.arg<uint8_t>(1));

            if (!range)
            {
                return uefi::unsupported;
            }

            if (c.arg(3) != 0)
            {
                auto data = describe_range(
                    range->of_ports ? range_of_ports : range_of_memory, range->address, range->size, 32
                );

                data.insert(data.end(), end_of_ranges.begin(), end_of_ranges.end());

                const auto resources = this->allocate_pool(uefi::boot_services_data, data.size());

                if (resources == 0)
                {
                    return uefi::out_of_resources;
                }

                this->write_memory(resources, data.data(), data.size());
                this->write<uint64_t>(c.arg(3), resources);
            }

            if (c.arg(2) != 0)
            {
                this->write<uint64_t>(c.arg(2), 0);
            }

            return uefi::success;
        });

        handlers["SetBarAttributes"] = on_function([](call& c, const pci_function& function) {
            if (c.arg(3) == 0 || c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }

            return c.arg(1) == 0 && registers_behind(function, c.arg<uint8_t>(2)) ? uefi::success : uefi::unsupported;
        });

        const auto functions = this->allocate_firmware(io::names.size() * sizeof(uint64_t));
        this->fill_table(functions, 0, "PciIo", io::names, handlers);

        for (const auto& function : this->pci_functions)
        {
            const auto protocol = this->allocate_firmware(io::size);

            for (size_t i = 0; i < io::names.size(); ++i)
            {
                this->write<uint64_t>(
                    protocol + i * sizeof(uint64_t), this->read<uint64_t>(functions + i * sizeof(uint64_t))
                );
            }

            const std::pair place{function.device, function.function};
            this->pci_protocols[protocol] = place;

            uint64_t handle{};
            this->install_protocol(handle, uefi::guids::device_path, this->add_bus_path(place));
            this->install_protocol(handle, uefi::guids::pci_io, protocol);
        }
    }
}
