#pragma once

#include "uefi_ata_device.hpp"
#include "uefi_disk.hpp"

#include <string>

namespace sogen
{
    // A drive for DVDs at the end of a link, with one in it: it takes its commands in packets (Multi-Media Commands -
    // 6), reads blocks of 2048 bytes, and has a tray a system locks and opens.
    class cd_drive : public ata_device
    {
      public:
        // The medium is looked for with each command, as that of a disk is.
        cd_drive(std::function<const uefi::virtual_disk*()> medium, std::string serial_number, disk_notes notes);

        uint32_t signature() const override;
        std::array<uint16_t, 256> identity() const override;
        drive_transfer take(const drive_command& command) override;
        drive_answer run(const drive_command& command, std::span<const std::byte> data) override;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

      private:
        // Why a command failed, as REQUEST SENSE tells it. Without a key it did not.
        struct problem
        {
            uint8_t key{};
            uint16_t about{};

            friend auto fields_of(uefi::archive::is<problem> auto& value)
            {
                auto& [key, about] = value;
                return std::tie(key, about);
            }
        };

        using packet_view = std::span<const uint8_t>;
        using reply = std::vector<std::byte>;

        struct packet_command;

        std::function<const uefi::virtual_disk*()> medium_;

        std::string serial_number_;
        disk_notes notes_;

        problem last_problem_{};
        bool tray_is_open_{};
        bool is_locked_{};

        // The next command that needs the medium is told that it may be another one.
        bool medium_has_changed_{};

        // What has happened to the medium since somebody asked.
        uint8_t event_{};

        template <typename Drive>
        static auto parts(Drive& drive);

        void forget_settings() override;

        static const packet_command* find_packet_command(uint8_t code);

        const uefi::virtual_disk* medium() const;
        uint32_t blocks() const;

        drive_answer run_packet(const drive_command& command);
        problem run_packet_command(packet_view packet, reply& data);

        // The commands: each says what went wrong, and leaves what it answers.
        problem test_ready(packet_view packet, reply& data);
        problem tell_problem(packet_view packet, reply& data);
        problem tell_kind(packet_view packet, reply& data);
        problem move_tray(packet_view packet, reply& data);
        problem lock_tray(packet_view packet, reply& data);
        problem tell_capacity(packet_view packet, reply& data);
        problem read(packet_view packet, reply& data);
        problem seek(packet_view packet, reply& data);
        problem tell_contents(packet_view packet, reply& data);
        problem tell_features(packet_view packet, reply& data);
        problem tell_events(packet_view packet, reply& data);
        problem tell_disc(packet_view packet, reply& data);
        problem tell_modes(packet_view packet, reply& data);
        problem tell_structure(packet_view packet, reply& data);
        problem tell_mechanism(packet_view packet, reply& data);

        void add_mode_page(reply& data, uint8_t page) const;
        void add_feature(reply& data, uint16_t feature) const;
    };
}
