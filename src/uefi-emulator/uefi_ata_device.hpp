#pragma once

#include "uefi_sata_drive.hpp"

#include <functional>
#include <optional>
#include <string_view>

namespace sogen
{
    // What the machine wants to hear of the use of a drive: the sectors of 512 bytes a command is for, that the host
    // does not hand out the file they are read from, and a command the drive does not have.
    struct disk_notes
    {
        std::function<void(uint64_t first, uint64_t count, bool writes)> uses{};
        std::function<void()> cannot_read{};
        std::function<void(uint8_t code)> lacks{};
    };

    // What a disk and a CD drive have in common (ATA/ATAPI Command Set - 3): the speed of the link, the mode data is
    // moved in, the power, and how a drive tells of itself.
    class ata_device : public sata_drive
    {
      public:
        void connect(uint8_t generation) override;
        void reset() override;
        bool sleeps() const override;

      protected:
        using identity_words = std::array<uint16_t, 256>;

        // What a system sets, and a reset takes back.
        struct link_settings
        {
            // The transfer mode that was chosen last, of one of the two kinds.
            std::optional<uint8_t> multiword_mode{};
            std::optional<uint8_t> ultra_mode{uint8_t{6}};
            bool outlives_reset{};

            friend auto fields_of(uefi::archive::is<link_settings> auto& value)
            {
                auto& [multiword_mode, ultra_mode, outlives_reset] = value;
                return std::tie(multiword_mode, ultra_mode, outlives_reset);
            }
        };

        ata_device();

        // A reset takes back what was set: what the kind of drive has beside the settings of the link.
        virtual void forget_settings() = 0;

        // As CHECK POWER MODE says it.
        uint8_t power() const;
        void wake();

        static drive_answer failure(uint8_t error, uint64_t address = 0);

        // The answer to a question of which kind the drive is, by its signature.
        drive_answer kind_of_drive() const;
        static drive_answer answer_with(const identity_words& words);

        static void put_text(std::span<uint16_t> words, std::string_view text);
        void put_modes(identity_words& words) const;

        // The last byte makes all of them add up to zero.
        static void seal(std::span<std::byte> page);
        static void seal(identity_words& words);

        // Nothing for a feature or a command that is not one of all drives.
        std::optional<drive_answer> set_common_feature(uint8_t feature, uint8_t value);
        std::optional<drive_answer> run_power_command(uint8_t code);

        template <typename Device>
        static auto common_parts(Device& device)
        {
            return std::tie(device.link_, device.generation_, device.power_);
        }

      private:
        link_settings link_{};
        uint8_t generation_{};

        // Nothing for a drive that sleeps.
        std::optional<uint8_t> power_;

        bool set_transfer_mode(uint8_t mode);
    };
}
