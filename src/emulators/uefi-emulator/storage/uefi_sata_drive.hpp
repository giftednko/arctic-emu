#pragma once

#include "../state/uefi_archive.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <tuple>
#include <vector>

namespace sogen
{
    // A command as its frame brings it to a drive.
    struct drive_command
    {
        uint8_t code{};
        uint8_t device{};
        uint16_t features{};
        uint16_t count{};

        // 48 bits.
        uint64_t address{};

        // What a drive that takes its commands in packets is to do.
        std::array<uint8_t, 16> packet{};

        friend auto fields_of(uefi::archive::is<drive_command> auto& value)
        {
            auto& [code, device, features, count, address, packet] = value;
            return std::tie(code, device, features, count, address, packet);
        }
    };

    // How a command moves its data.
    struct drive_transfer
    {
        uint64_t bytes{};
        bool to_drive{};

        // The drive announces the data in blocks of so many bytes, or moves them by itself where that is 0.
        uint32_t block{};

        // One of the commands the drive has several of at a time.
        bool queued{};

        // Behind the data the drive says once more that the command is over.
        bool ends_apart{};

        friend auto fields_of(uefi::archive::is<drive_transfer> auto& value)
        {
            auto& [bytes, to_drive, block, queued, ends_apart] = value;
            return std::tie(bytes, to_drive, block, queued, ends_apart);
        }
    };

    // What a drive says when a command is over.
    struct drive_answer
    {
        bool failed{};
        uint8_t error{};
        uint16_t count{};
        uint64_t address{};
        std::vector<std::byte> data{};
    };

    // What is at the other end of a link of the SATA controller.
    class sata_drive
    {
      public:
        sata_drive() = default;
        virtual ~sata_drive() = default;

        sata_drive(const sata_drive&) = delete;
        sata_drive& operator=(const sata_drive&) = delete;

        // By what a drive says of which kind it is, behind a reset: its count, and above it the three low bytes of its
        // address.
        virtual uint32_t signature() const = 0;

        // What it says of itself when it is asked.
        virtual std::array<uint16_t, 256> identity() const = 0;

        // The link has come up, at the speed of its first, second or third generation.
        virtual void connect(uint8_t generation) = 0;
        virtual void reset() = 0;

        // It answers to nothing but a reset.
        virtual bool sleeps() const = 0;

        // The drive takes a command, and carries it out once its time is over: with the data the system has for it.
        virtual drive_transfer take(const drive_command& command) = 0;
        virtual drive_answer run(const drive_command& command, std::span<const std::byte> data) = 0;

        virtual void serialize(utils::buffer_serializer& buffer) const = 0;
        virtual void deserialize(utils::buffer_deserializer& buffer) = 0;
    };
}
