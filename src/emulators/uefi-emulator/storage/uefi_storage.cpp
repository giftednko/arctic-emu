#include "uefi_storage.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace sogen
{
    namespace reg = uefi::ahci;
    namespace ata = uefi::ata;

    namespace
    {
        template <typename T>
        void put(const std::span<uint8_t> bytes, const size_t offset, const T value)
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

        // 48 bits, in two times three bytes with one of another field between them.
        uint64_t address_in(const std::span<const uint8_t> frame)
        {
            return uint64_t{get<uint32_t>(frame, 4) & 0xFFFFFF} | (uint64_t{get<uint32_t>(frame, 8) & 0xFFFFFF} << 24);
        }

        // Where the bits that are written do something, and those that are not nothing.
        bool acts_on_ones(const uint32_t offset)
        {
            const auto in_port = offset % reg::port_size;

            return offset < reg::first_port ? offset == reg::interrupt_status
                                            : in_port == reg::port_status || in_port == reg::link_error
                    || in_port == reg::active || in_port == reg::issued;
        }

        // The link is reset, or off, for as long as the field of its control register asks for it.
        bool holds_link_down(const uint32_t link_control)
        {
            const auto wanted = link_control & reg::link_detect;
            return wanted == reg::link_reset || wanted == reg::link_off;
        }

        uint8_t generation_of(const uint32_t link_status)
        {
            return static_cast<uint8_t>((link_status & reg::link_speed) >> reg::link_speed_shift);
        }
    }

    // --[ The controller and what is on it
    // ]------------------------------------------------------------------------------

    storage_controller::storage_controller(pci_connection machine)
        : machine_(std::move(machine))
    {
    }

    void storage_controller::attach(const size_t port, std::unique_ptr<sata_drive> drive)
    {
        this->drives_.at(port) = std::move(drive);
        this->reset_port(port);
    }

    const sata_drive* storage_controller::drive(const size_t port) const
    {
        return this->drives_.at(port).get();
    }

    std::string_view storage_controller::name() const
    {
        return "the SATA controller";
    }

    std::optional<uefi_device::pci_identity> storage_controller::pci() const
    {
        namespace bus = uefi::pci;

        return pci_identity{
            .device = pci_device,
            .function = pci_function,
            .vendor = bus::intel,
            .id = bus::storage_id,
            .revision = 2,
            .base_class = 0x01,
            .subclass = 0x06,
            .interface = 0x01,
            .subsystem_vendor = bus::intel,
            .subsystem = bus::storage_id,
            .interrupt_line = bus::storage_interrupt_line,
            .windows = {{.base_register = 5, .size = bus::storage_registers_size, .address = bus::storage_registers}},
            .has_siblings = true,
            .power_management = bus::storage_power_management,
            .messages = bus::storage_messages,
        };
    }

    // The same as if each port had its engine stopped (2.1.2).
    void storage_controller::lose_bus()
    {
        std::ranges::for_each(this->ports_, stop_commands);
    }

    void storage_controller::stop_commands(port& unit)
    {
        unit.issued = 0;
        unit.active = 0;
        unit.halted = false;
        unit.next_slot = 0;
        unit.running.clear();
        unit.link_busy_until = 0;
    }

    void storage_controller::reset_port(const size_t index)
    {
        auto& unit = this->ports_[index];
        stop_commands(unit);
        unit.resetting = false;

        auto* drive = this->drives_[index].get();

        if (!drive)
        {
            unit.task_file = reg::no_task_file;
            unit.signature = reg::no_signature;
            unit.link_status = 0;
            unit.link_error = 0;

            return;
        }

        // The link has come up, as fast as it may be, and the drive answers with its signature.
        const auto limit = unit.link_control & reg::link_speed;
        const auto fastest = reg::link_up & reg::link_speed;

        unit.link_status = (reg::link_up & ~reg::link_speed) | (limit == 0 ? fastest : std::min(limit, fastest));
        unit.link_error = reg::link_exchanged | reg::link_changed;
        drive->connect(generation_of(unit.link_status));
        this->post_signature(unit, *drive);
    }

    // --[ Its registers
    // ]-------------------------------------------------------------------------------------------------

    uint32_t storage_controller::read_window(size_t, const uint32_t offset, const size_t size)
    {
        const auto value = this->read_register(offset & ~uint32_t{3}) >> ((offset & 3) * 8);
        return value & static_cast<uint32_t>(~uint64_t{0} >> (64 - 8 * size));
    }

    void storage_controller::write_window(size_t, const uint32_t offset, const size_t size, const uint32_t value)
    {
        const auto at = offset & ~uint32_t{3};
        const auto shift = (offset & 3) * 8;
        const auto mask = static_cast<uint32_t>(~uint64_t{0} >> (64 - 8 * size)) << shift;
        const auto others = acts_on_ones(at) ? 0 : this->read_register(at) & ~mask;

        this->write_register(at, others | ((value << shift) & mask));
    }

    uint32_t storage_controller::read_register(const uint32_t offset) const
    {
        if (offset >= reg::first_port)
        {
            const auto index = (offset - reg::first_port) / reg::port_size;

            return index < this->ports_.size()
                ? this->read_port_register(this->ports_[index], static_cast<uint32_t>(offset % reg::port_size))
                : 0;
        }

        switch (offset)
        {
        case reg::capabilities:
            return reg::capabilities_value;
        case reg::control:
            return this->control_;
        case reg::interrupt_status:
            return this->interrupt_status_;
        case reg::ports_implemented:
            return (uint32_t{1} << reg::ports) - 1;
        case reg::version:
            return reg::version_value;
        default:
            return 0;
        }
    }

    uint32_t storage_controller::read_port_register(const port& unit, const uint32_t offset) const
    {
        switch (offset)
        {
        case reg::command_list:
            return unit.command_list;
        case reg::command_list_high:
            return unit.command_list_high;
        case reg::received:
            return unit.received;
        case reg::received_high:
            return unit.received_high;
        case reg::port_status:
            return status_of(unit);
        case reg::port_enable:
            return unit.enable;
        case reg::port_command:
            return unit.command | reg::spun_up | reg::powered;
        case reg::task_file:
            return unit.task_file;
        case reg::signature:
            return unit.signature;
        case reg::link_status:
            return unit.link_status;
        case reg::link_control:
            return unit.link_control;
        case reg::link_error:
            return unit.link_error;
        case reg::active:
            return unit.active;
        case reg::issued:
            return unit.issued;
        default:
            return 0;
        }
    }

    void storage_controller::write_register(const uint32_t offset, const uint32_t value)
    {
        uint32_t again{};

        if (offset >= reg::first_port)
        {
            if (const auto index = (offset - reg::first_port) / reg::port_size; index < this->ports_.size())
            {
                this->write_port_register(index, static_cast<uint32_t>(offset % reg::port_size), value);
                this->take_commands(index);
            }
        }
        else if (offset == reg::control)
        {
            this->write_control(value);
        }
        else if (offset == reg::interrupt_status)
        {
            // What is left behind it is worth a message of its own (10.7.2).
            const auto taken_back = std::exchange(this->interrupt_status_, this->interrupt_status_ & ~value) & value;
            again = taken_back != 0 ? ~uint32_t{0} : 0;
        }

        this->update_interrupt(again);
    }

    void storage_controller::write_control(const uint32_t value)
    {
        if ((value & reg::controller_reset) == 0)
        {
            this->control_ = reg::controller_enabled | (value & reg::interrupts_enabled);
            return;
        }

        this->control_ = reg::controller_enabled;
        this->interrupt_status_ = 0;

        for (size_t i = 0; i < this->ports_.size(); ++i)
        {
            auto& unit = this->ports_[i];
            unit.command = 0;
            unit.enable = 0;
            unit.status = 0;
            unit.link_control = 0;

            this->reset_port(i);
        }
    }

    void storage_controller::write_port_register(const size_t index, const uint32_t offset, const uint32_t value)
    {
        auto& unit = this->ports_[index];
        const auto is_started = (unit.command & reg::started) != 0;

        switch (offset)
        {
        case reg::command_list:
            unit.command_list = value & ~uint32_t{0x3FF};
            break;

        case reg::command_list_high:
            unit.command_list_high = value;
            break;

        case reg::received:
            unit.received = value & ~uint32_t{0xFF};
            break;

        case reg::received_high:
            unit.received_high = value;
            break;

        case reg::port_status:
            unit.status &= ~value;
            break;

        case reg::port_enable:
            unit.enable = value & reg::port_enable_bits;
            break;

        case reg::port_command:
            this->write_port_command(unit, value);
            break;

        case reg::link_control:
            this->control_link(index, value);
            break;

        case reg::link_error:
            unit.link_error &= ~value;
            break;

        // The two are held empty while the engine stands (3.3.13, 3.3.14).
        case reg::active:
            unit.active |= is_started ? value : 0;
            break;

        case reg::issued:
            unit.issued |= is_started ? value : 0;
            break;

        default:
            break;
        }
    }

    void storage_controller::write_port_command(port& unit, const uint32_t value)
    {
        const auto was_started = (unit.command & reg::started) != 0;

        unit.command = (unit.command & reg::current_slot)
            | (value & (reg::started | reg::receives | reg::drive_takes_packets));

        // The two engines run when they are started. The list of commands is empty when its engine stops, and a command
        // that had held the port up is forgotten with it.
        unit.command |= (unit.command & reg::started) != 0 ? reg::running : 0;
        unit.command |= (unit.command & reg::receives) != 0 ? reg::receiving : 0;

        if (was_started && (unit.command & reg::started) == 0)
        {
            unit.command &= ~reg::current_slot;
            stop_commands(unit);
        }

        if ((value & reg::clears_busy) != 0)
        {
            unit.task_file &= ~uint32_t{ata::busy | ata::data_request};
        }
    }

    // The link comes up when the register lets go of it.
    void storage_controller::control_link(const size_t index, const uint32_t value)
    {
        auto& unit = this->ports_[index];
        const auto was_down = holds_link_down(std::exchange(unit.link_control, value));

        if (holds_link_down(value))
        {
            stop_commands(unit);
            unit.link_status = (value & reg::link_detect) == reg::link_off ? reg::link_off : 0;
            unit.task_file = reg::no_task_file;
        }
        else if (was_down)
        {
            this->reset_port(index);
        }
    }

    // --[ Its interrupt
    // ]-------------------------------------------------------------------------------------------------

    uint32_t storage_controller::status_of(const port& unit)
    {
        return unit.status | ((unit.link_error & reg::link_exchanged) != 0 ? reg::connect_changed : 0)
            | ((unit.link_error & reg::link_changed) != 0 ? reg::link_state_changed : 0);
    }

    void storage_controller::update_interrupt(const uint32_t again)
    {
        for (size_t i = 0; i < this->ports_.size(); ++i)
        {
            if ((status_of(this->ports_[i]) & this->ports_[i].enable) != 0)
            {
                this->interrupt_status_ |= uint32_t{1} << i;
            }
        }

        this->machine_.set_interrupt(
            (this->control_ & reg::interrupts_enabled) != 0 ? this->interrupt_status_ : 0, again
        );
    }

    // --[ The commands
    // ]--------------------------------------------------------------------------------------------------

    std::optional<uint64_t> storage_controller::next_event() const
    {
        std::optional<uint64_t> next{};

        for (const auto& unit : this->ports_)
        {
            for (const auto& command : unit.running)
            {
                next = std::min(next.value_or(command.over_at), command.over_at);
            }
        }

        return next;
    }

    void storage_controller::service(const uint64_t now)
    {
        auto has_finished = false;

        for (size_t i = 0; i < this->ports_.size(); ++i)
        {
            auto& running = this->ports_[i].running;

            while (!running.empty() && running.front().over_at <= now)
            {
                // They are over in the order they were taken in, since they share the link.
                const auto done = running.front();

                running.erase(running.begin());
                this->finish_command(i, done);
                this->take_commands(i);
                has_finished = true;
            }
        }

        if (has_finished)
        {
            this->update_interrupt();
        }
    }

    void storage_controller::take_commands(const size_t index)
    {
        auto& unit = this->ports_[index];
        const auto* drive = this->drives_[index].get();

        const auto is_ready = [&] {
            return drive && !drive->sleeps()
                && (unit.link_status & reg::link_detect) == (reg::link_up & reg::link_detect)
                && (unit.command & reg::started) != 0 && !unit.halted
                && (unit.task_file & (ata::busy | ata::data_request)) == 0;
        };

        while (unit.issued != 0 && is_ready() && this->machine_.masters_bus())
        {
            const auto behind = static_cast<uint32_t>(
                std::countr_zero(std::rotr(unit.issued, static_cast<int>(unit.next_slot)))
            );

            this->take_command(index, (unit.next_slot + behind) % reg::slots);
        }
    }

    void storage_controller::take_command(const size_t index, const uint32_t slot)
    {
        auto& unit = this->ports_[index];
        const auto list = (uint64_t{unit.command_list_high} << 32) | unit.command_list;
        const auto place = list + uint64_t{slot} * reg::header_size;
        std::array<uint8_t, reg::header_size> bytes{};
        std::array<uint8_t, reg::frame_size> frame{};
        const std::span<const uint8_t> header{bytes};
        const std::span<const uint8_t> fis{frame};
        const auto is_readable = this->machine_.read_memory(place, bytes);
        const auto table = get<uint64_t>(header, 8) & ~uint64_t{0x7F};

        if (!is_readable || !this->machine_.read_memory(table, frame) || fis[0] != reg::host_to_device)
        {
            // The list or the table is not memory of the machine: the controller cannot go on with this port.
            unit.status |= reg::bus_error;
            unit.halted = true;

            return;
        }

        const auto bit = uint32_t{1} << slot;

        unit.command = (unit.command & ~reg::current_slot) | (slot << reg::current_slot_shift);
        unit.next_slot = (slot + 1) % reg::slots;

        if ((fis[1] & reg::is_command) == 0)
        {
            unit.issued &= ~bit;
            this->control_drive(index, fis[15], (get<uint16_t>(header, 0) & reg::clears_busy_once_sent) != 0);

            return;
        }

        drive_command command{
            .code = fis[2],
            .device = fis[7],
            .features = static_cast<uint16_t>(fis[3] | (fis[11] << 8)),
            .count = get<uint16_t>(fis, 12),
            .address = address_in(fis),
        };

        if ((get<uint16_t>(header, 0) & reg::has_packet) != 0)
        {
            this->machine_.read_memory(table + reg::packet, command.packet);
        }

        const auto transfer = this->drives_[index]->take(command);
        const auto speed = reg::slowest_link << (generation_of(unit.link_status) - 1);
        const auto ready = std::max(this->machine_.now() + reg::drive_latency, unit.link_busy_until);

        unit.link_busy_until = ready + (transfer.bytes * 1000 + speed - 1) / speed;

        unit.running.push_back({
            .slot = slot,
            .header = place,
            .table = table,
            .regions = get<uint16_t>(header, 2),
            .command = command,
            .transfer = transfer,
            .over_at = unit.link_busy_until,
        });

        if (!transfer.queued)
        {
            unit.task_file = (unit.task_file & 0xFF) | ata::busy;
            return;
        }

        // The drive has it among its own, and is ready for the next one.
        unit.issued &= ~bit;
        unit.task_file = ata::ready | ata::seek_complete;
        this->post(unit, {.place = reg::register_fis});
    }

    // The drive is held in reset while the bit is set, and answers with its signature when it is taken back.
    void storage_controller::control_drive(const size_t index, const uint8_t control, const bool clears_busy)
    {
        auto& unit = this->ports_[index];

        if ((control & ata::software_reset) != 0)
        {
            unit.resetting = true;
            unit.active = 0;
            unit.running.clear();
            unit.task_file = clears_busy ? ata::ready : ata::busy;
        }
        else if (std::exchange(unit.resetting, false))
        {
            this->drives_[index]->reset();
            this->post_signature(unit, *this->drives_[index]);
        }
    }

    void storage_controller::finish_command(const size_t index, const running_command& done)
    {
        auto& unit = this->ports_[index];
        std::vector<std::byte> given(static_cast<size_t>(done.transfer.to_drive ? done.transfer.bytes : 0));
        auto result = this->move_data(unit, done, given, false);
        drive_answer answer{};

        if (result == moved::all)
        {
            answer = this->drives_[index]->run(done.command, given);
            result = this->move_data(unit, done, answer.data, true);
        }

        if (result != moved::all)
        {
            // The mistake is the system's and not the drive's (6.1.1, 6.1.5): the drive has no error to tell of.
            unit.status |= result == moved::no_room ? reg::overflow : reg::bus_error;
            unit.task_file = ata::ready | ata::seek_complete;
            unit.halted = true;
            unit.running.clear();

            return;
        }

        if (answer.failed)
        {
            this->report_failure(unit, done, answer);
            return;
        }

        this->report_success(unit, done, answer, static_cast<uint32_t>(given.size() + answer.data.size()));
    }

    void storage_controller::report_success(
        port& unit,
        const running_command& done,
        const drive_answer& answer,
        const uint32_t bytes
    )
    {
        const auto bit = uint32_t{1} << done.slot;

        this->machine_.write_memory(
            done.header + reg::bytes_moved, std::bit_cast<std::array<uint8_t, sizeof(bytes)>>(bytes)
        );

        unit.task_file = uint32_t{ata::ready | ata::seek_complete} | (uint32_t{answer.error} << 8);

        if (done.transfer.queued)
        {
            unit.active &= ~bit;
            unit.status |= reg::bits_received;
            this->post(unit, {.place = reg::bits_fis, .interrupts = true, .done = bit});

            return;
        }

        unit.issued &= ~bit;

        if (!answer.data.empty() && done.transfer.block != 0)
        {
            unit.status |= reg::setup_received;

            this->post(
                unit,
                {
                    .place = reg::setup_fis,
                    .interrupts = true,
                    .address = answer.address,
                    .count = answer.count,
                    .done = (bytes - 1) % done.transfer.block + 1,
                }
            );

            if (!done.transfer.ends_apart)
            {
                return;
            }
        }

        unit.status |= reg::register_received;

        this->post(
            unit, {.place = reg::register_fis, .interrupts = true, .address = answer.address, .count = answer.count}
        );
    }

    // The port takes no other command until the system has looked at it. One of a queue is said to have failed by the
    // bits of the queue, and all that the drive has are gone with it (6.2.2.2).
    void storage_controller::report_failure(port& unit, const running_command& done, const drive_answer& answer)
    {
        unit.task_file = uint32_t{ata::ready | ata::seek_complete | ata::failed} | (uint32_t{answer.error} << 8);
        unit.status |= reg::task_file_error | (done.transfer.queued ? reg::bits_received : reg::register_received);
        unit.halted = true;
        unit.running.clear();

        this->post(
            unit,
            {
                .place = done.transfer.queued ? reg::bits_fis : reg::register_fis,
                .interrupts = true,
                .address = answer.address,
                .count = answer.count,
            }
        );
    }

    // The regions of memory the data of a command goes to or comes from, one behind the other.
    storage_controller::moved storage_controller::move_data(
        port& unit,
        const running_command& done,
        const std::span<std::byte> data,
        const bool to_memory
    )
    {
        size_t so_far{};

        for (uint32_t i = 0; i < done.regions && so_far < data.size(); ++i)
        {
            std::array<uint8_t, 16> region{};

            if (!this->machine_.read_memory(done.table + reg::first_region + uint64_t{i} * region.size(), region))
            {
                return moved::no_memory;
            }

            const auto address = get<uint64_t>(region, 0);
            const auto description = get<uint32_t>(region, 12);
            const auto size = size_t{description & reg::region_size} + 1;
            const auto count = std::min(data.size() - so_far, size);
            const std::span part{reinterpret_cast<uint8_t*>(data.data() + so_far), count};

            if (to_memory ? !this->machine_.write_memory(address, part) : !this->machine_.read_memory(address, part))
            {
                return moved::no_memory;
            }

            unit.status |= count == size && (description & reg::region_interrupts) != 0 ? reg::region_done : 0;
            so_far += count;
        }

        return so_far == data.size() ? moved::all : moved::no_room;
    }

    // --[ The frames of the drive
    // ]---------------------------------------------------------------------------------------

    void storage_controller::post_signature(port& unit, const sata_drive& drive)
    {
        unit.signature = drive.signature();
        unit.task_file = reg::reset_task_file;

        this->post(
            unit,
            {
                .place = reg::register_fis,
                .address = unit.signature >> 8,
                .count = static_cast<uint16_t>(unit.signature & 0xFF),
            }
        );
    }

    // The area a port receives them in, when the system has it receive them.
    void storage_controller::post(const port& unit, const frame& what)
    {
        if ((unit.command & reg::receives) == 0)
        {
            return;
        }

        std::array<uint8_t, 20> bytes{};
        const std::span<uint8_t> fis{bytes};
        const auto status = static_cast<uint8_t>(unit.task_file);
        const auto error = static_cast<uint8_t>(unit.task_file >> 8);
        const uint8_t interrupts = what.interrupts ? 0x40 : 0;
        size_t size = bytes.size();

        if (what.place == reg::bits_fis)
        {
            size = 8;

            fis[0] = reg::device_bits;
            fis[1] = interrupts;
            fis[2] = status & 0x77;
            fis[3] = error;

            put(fis, 4, what.done);
        }
        else
        {
            const auto announces = what.place == reg::setup_fis;

            put(fis, 4, static_cast<uint32_t>(what.address & 0xFFFFFF) | (uint32_t{0x40} << 24));
            put(fis, 8, static_cast<uint32_t>((what.address >> 24) & 0xFFFFFF));
            put(fis, 12, what.count);

            fis[0] = announces ? reg::setup : reg::device_to_host;
            fis[1] = static_cast<uint8_t>(interrupts | (announces ? 0x20 : 0));
            fis[2] = announces ? static_cast<uint8_t>(status | ata::data_request) : status;
            fis[3] = error;

            if (announces)
            {
                fis[15] = status;
                put(fis, 16, static_cast<uint16_t>(what.done));
            }
        }

        const auto area = (uint64_t{unit.received_high} << 32) | unit.received;
        this->machine_.write_memory(area + what.place, fis.first(size));
    }

    // --[ The state
    // ]-----------------------------------------------------------------------------------------------------

    template <typename Controller>
    auto storage_controller::parts(Controller& controller)
    {
        return std::tie(controller.control_, controller.interrupt_status_, controller.ports_);
    }

    void storage_controller::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, parts(*this));

        for (const auto& drive : this->drives_)
        {
            if (drive)
            {
                drive->serialize(buffer);
            }
        }
    }

    void storage_controller::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = parts(*this);
        uefi::archive::read(buffer, members);

        for (const auto& drive : this->drives_)
        {
            if (drive)
            {
                drive->deserialize(buffer);
            }
        }
    }
}
