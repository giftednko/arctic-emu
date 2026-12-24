#pragma once

#include "../devices/uefi_device.hpp"
#include "../uefi_layout.hpp"
#include "uefi_sata_drive.hpp"

#include <array>
#include <memory>

namespace sogen
{
    // The chipset's SATA controller in AHCI mode (Serial ATA AHCI 1.3.1): the registers behind its sixth base address
    // register, and on each of its ports a drive or none. A command takes the time its data is on the link, and that of
    // the drive.
    class storage_controller : public uefi_device
    {
      public:
        static constexpr uint8_t pci_device = 0x1F;
        static constexpr uint8_t pci_function = 2;

        explicit storage_controller(pci_connection machine);

        void attach(size_t port, std::unique_ptr<sata_drive> drive);
        const sata_drive* drive(size_t port) const;

        std::string_view name() const override;
        std::optional<pci_identity> pci() const override;
        void lose_bus() override;
        uint32_t read_window(size_t window, uint32_t offset, size_t size) override;
        void write_window(size_t window, uint32_t offset, size_t size, uint32_t value) override;
        std::optional<uint64_t> next_event() const override;
        void service(uint64_t now) override;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

      private:
        // A command the drive has, and when it is over.
        struct running_command
        {
            uint32_t slot{};
            uint64_t header{};
            uint64_t table{};
            uint32_t regions{};
            drive_command command{};
            drive_transfer transfer{};
            uint64_t over_at{};

            friend auto fields_of(uefi::archive::is<running_command> auto& value)
            {
                auto& [slot, header, table, regions, command, transfer, over_at] = value;
                return std::tie(slot, header, table, regions, command, transfer, over_at);
            }
        };

        struct port
        {
            // A command failed, and the port takes no other until its engine is started again.
            bool halted{};
            bool resetting{};
            uint32_t command_list{};
            uint32_t command_list_high{};
            uint32_t received{};
            uint32_t received_high{};
            uint32_t status{};
            uint32_t enable{};
            uint32_t command{};
            uint32_t task_file{uefi::ahci::no_task_file};
            uint32_t signature{uefi::ahci::no_signature};

            uint32_t link_status{};
            uint32_t link_control{};
            uint32_t link_error{};

            uint32_t active{};
            uint32_t issued{};

            // The slot that is looked at first for the next command.
            uint32_t next_slot{};
            std::vector<running_command> running{};

            // When the link has carried the data of all of them.
            uint64_t link_busy_until{};

            friend auto fields_of(uefi::archive::is<port> auto& value)
            {
                auto& [halted, resetting, command_list, command_list_high, received, received_high, status, enable, command, task_file, signature, link_status, link_control, link_error, active, issued, next_slot, running, link_busy_until] =
                    value;

                return std::tie(
                    halted,
                    resetting,
                    command_list,
                    command_list_high,
                    received,
                    received_high,
                    status,
                    enable,
                    command,
                    task_file,
                    signature,
                    link_status,
                    link_control,
                    link_error,
                    active,
                    issued,
                    next_slot,
                    running,
                    link_busy_until
                );
            }
        };

        // What the port keeps of a frame of the drive.
        struct frame
        {
            uint64_t place{};
            bool interrupts{};
            uint64_t address{};
            uint16_t count{};

            // The commands of the queue that are over, or the bytes the drive announces.
            uint32_t done{};
        };

        enum class moved : uint8_t
        {
            all,
            no_memory,
            no_room,
        };

        pci_connection machine_;
        uint32_t control_{uefi::ahci::controller_enabled};
        uint32_t interrupt_status_{};
        std::array<port, uefi::ahci::ports> ports_{};
        std::array<std::unique_ptr<sata_drive>, uefi::ahci::ports> drives_{};

        template <typename Controller>
        static auto parts(Controller& controller);

        uint32_t read_register(uint32_t offset) const;
        void write_register(uint32_t offset, uint32_t value);
        uint32_t read_port_register(const port& unit, uint32_t offset) const;
        void write_port_register(size_t index, uint32_t offset, uint32_t value);
        void write_control(uint32_t value);
        void write_port_command(port& unit, uint32_t value);
        void control_link(size_t index, uint32_t value);
        void reset_port(size_t index);

        // Its list of commands is empty, and none is on its way.
        static void stop_commands(port& unit);
        static uint32_t status_of(const port& unit);
        void update_interrupt(uint32_t again = 0);

        void take_commands(size_t index);
        void take_command(size_t index, uint32_t slot);
        void control_drive(size_t index, uint8_t control, bool clears_busy);
        void finish_command(size_t index, const running_command& done);
        void report_success(port& unit, const running_command& done, const drive_answer& answer, uint32_t bytes);
        void report_failure(port& unit, const running_command& done, const drive_answer& answer);
        moved move_data(port& unit, const running_command& done, std::span<std::byte> data, bool to_memory);
        void post(const port& unit, const frame& what);
        void post_signature(port& unit, const sata_drive& drive);
    };
}
