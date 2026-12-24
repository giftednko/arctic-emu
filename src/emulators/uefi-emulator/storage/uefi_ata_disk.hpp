#pragma once

#include "uefi_ata_device.hpp"
#include "uefi_disk.hpp"

#include <string>

namespace sogen
{
    // A disk without moving parts at the end of a link, with the commands of ACS-3 (ATA/ATAPI Command Set - 3) a system
    // uses of one: sectors by addresses of 48 bits, up to 32 commands at a time, what it says of its health, its logs,
    // and sectors that are given back.
    class ata_disk : public ata_device
    {
      public:
        // The sectors are looked for with each command: the disk is on its link before the machine has made them.
        ata_disk(std::function<uefi::virtual_disk*()> content, std::string serial_number, disk_notes notes);

        uint32_t signature() const override;
        std::array<uint16_t, 256> identity() const override;
        void reset() override;
        drive_transfer take(const drive_command& command) override;
        drive_answer run(const drive_command& command, std::span<const std::byte> data) override;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

      private:
        // What a system sets, and a reset takes back.
        struct settings
        {
            bool caches_writes{true};
            bool looks_ahead{true};

            // The sectors of a block of the commands that move several with one announcement, or 0 while there is no
            // such size.
            uint8_t block{};

            friend auto fields_of(uefi::archive::is<settings> auto& value)
            {
                auto& [caches_writes, looks_ahead, block] = value;
                return std::tie(caches_writes, looks_ahead, block);
            }
        };

        // The queued command that failed last. The disk takes no other until it was asked for this one.
        struct queue_error
        {
            drive_command command{};
            uint8_t error{};
            uint64_t address{};
            bool holds_queue{};

            friend auto fields_of(uefi::archive::is<queue_error> auto& value)
            {
                auto& [command, error, address, holds_queue] = value;
                return std::tie(command, error, address, holds_queue);
            }
        };

        struct sector_range
        {
            uint64_t first{};
            uint64_t count{};
        };

        struct sector_command;

        std::function<uefi::virtual_disk*()> content_;

        std::string serial_number_;
        disk_notes notes_;

        settings settings_{};
        bool tells_health_{true};
        uint64_t sectors_read_{};
        uint64_t sectors_written_{};
        std::optional<queue_error> queue_error_{};
        std::array<std::byte, uefi::virtual_disk::sector_size> buffer_{};

        template <typename Disk>
        static auto parts(Disk& disk);

        void forget_settings() override;

        static const sector_command* find_sector_command(uint8_t code);

        static sector_range range_of(const sector_command& kind, const drive_command& command);
        static std::vector<sector_range> ranges_to_discard(std::span<const std::byte> data);
        bool has(const sector_range& range) const;
        bool has_size(const sector_command& kind) const;
        bool is_held() const;

        drive_answer run_on_sectors(
            const sector_command& kind,
            const drive_command& command,
            std::span<const std::byte> data
        );

        drive_answer read_sectors(const sector_range& range);
        drive_answer discard(const drive_command& command, std::span<const std::byte> data);
        drive_answer set_feature(uint8_t feature, uint8_t value);
        drive_answer set_block(uint8_t sectors);

        drive_answer read_log(const drive_command& command);
        std::vector<std::byte> log_page(uint8_t log, uint16_t page) const;
        std::vector<std::byte> page_of_queue_error() const;
        std::vector<std::byte> page_of_identity(uint16_t page) const;
        drive_answer answer_of_health(const drive_command& command);
        std::vector<std::byte> health_values() const;
        static std::vector<std::byte> health_thresholds();
    };
}
