#include "uefi_ata_device.hpp"
#include "../uefi_layout.hpp"

#include <algorithm>
#include <numeric>
#include <string>

namespace sogen
{
    namespace ata = uefi::ata;

    ata_device::ata_device()
        : power_(ata::power_active)
    {
    }

    void ata_device::connect(const uint8_t generation)
    {
        this->generation_ = generation;
        this->link_ = {};
        this->reset();
    }

    void ata_device::reset()
    {
        if (!this->link_.outlives_reset)
        {
            this->link_ = {};
            this->forget_settings();
        }

        this->wake();
    }

    bool ata_device::sleeps() const
    {
        return !this->power_;
    }

    uint8_t ata_device::power() const
    {
        return this->power_.value_or(ata::power_standby);
    }

    void ata_device::wake()
    {
        this->power_ = ata::power_active;
    }

    drive_answer ata_device::failure(const uint8_t error, const uint64_t address)
    {
        return {.failed = true, .error = error, .address = address};
    }

    drive_answer ata_device::kind_of_drive() const
    {
        return {
            .error = 1,
            .count = static_cast<uint16_t>(this->signature() & 0xFF),
            .address = this->signature() >> 8,
        };
    }

    drive_answer ata_device::answer_with(const identity_words& words)
    {
        const auto bytes = std::as_bytes(std::span{words});
        return {.data = {bytes.begin(), bytes.end()}};
    }

    void ata_device::put_text(const std::span<uint16_t> words, const std::string_view text)
    {
        std::string padded{text};
        padded.resize(words.size() * 2, ' ');

        for (size_t i = 0; i < words.size(); ++i)
        {
            words[i] = static_cast<uint16_t>(
                (static_cast<uint8_t>(padded[2 * i]) << 8) | static_cast<uint8_t>(padded[2 * i + 1])
            );
        }
    }

    void ata_device::put_modes(identity_words& words) const
    {
        const auto chosen = [](const std::optional<uint8_t>& mode) {
            return static_cast<uint16_t>(mode ? 0x100U << *mode : 0);
        };

        words[53] = 0x0006;
        words[63] = static_cast<uint16_t>(0x0007 | chosen(this->link_.multiword_mode));
        words[64] = 0x0003;

        std::ranges::fill(std::span{words}.subspan(65, 4), uint16_t{120});

        words[77] = static_cast<uint16_t>(this->generation_ << 1);
        words[80] = 0x07F0;
        words[88] = static_cast<uint16_t>(0x007F | chosen(this->link_.ultra_mode));
    }

    void ata_device::seal(const std::span<std::byte> page)
    {
        const auto sum = std::accumulate(
            page.begin(), page.end() - 1, 0U, [](const uint32_t so_far, const std::byte value) {
                return so_far + static_cast<uint8_t>(value);
            }
        );

        page.back() = static_cast<std::byte>(0U - sum);
    }

    void ata_device::seal(identity_words& words)
    {
        words[255] = 0x00A5;
        seal(std::as_writable_bytes(std::span{words}));
    }

    std::optional<drive_answer> ata_device::set_common_feature(const uint8_t feature, const uint8_t value)
    {
        switch (feature)
        {
        case ata::feature::outlive_reset:
        case ata::feature::end_with_reset:
            this->link_.outlives_reset = feature == ata::feature::outlive_reset;
            return drive_answer{};

        case ata::feature::transfer_mode:
            return this->set_transfer_mode(value) ? drive_answer{} : failure(ata::aborted);

        default:
            return std::nullopt;
        }
    }

    bool ata_device::set_transfer_mode(const uint8_t mode)
    {
        // Above the number of the mode is its kind: data the processor moves, without and with a signal that slows it,
        // and two of data the drive moves.
        constexpr uint8_t plain = 0;
        constexpr uint8_t slowed = 1;
        constexpr uint8_t multiword = 4;
        constexpr uint8_t ultra = 8;

        const auto kind = static_cast<uint8_t>(mode >> 3);
        const auto number = static_cast<uint8_t>(mode & 7);

        if (kind == multiword && number <= 2)
        {
            this->link_.multiword_mode = number;
            this->link_.ultra_mode.reset();

            return true;
        }

        if (kind == ultra && number <= 6)
        {
            this->link_.ultra_mode = number;
            this->link_.multiword_mode.reset();

            return true;
        }

        return (kind == plain && number <= 1) || (kind == slowed && number <= 4);
    }

    std::optional<drive_answer> ata_device::run_power_command(const uint8_t code)
    {
        switch (code)
        {
        case ata::check_power:
            return drive_answer{.count = this->power()};

        case ata::sleep:
            this->power_.reset();
            return drive_answer{};

        case ata::idle:
        case ata::idle_immediate:
            this->power_ = ata::power_idle;
            return drive_answer{};

        case ata::standby:
        case ata::standby_immediate:
            this->power_ = ata::power_standby;
            return drive_answer{};

        default:
            return std::nullopt;
        }
    }
}
