#pragma once

#include "../state/uefi_archive.hpp"

#include <optional>
#include <vector>

namespace sogen::uefi
{
    // A log of measurements in the machine's memory: what the firmware remembers of it.
    struct measurement_log
    {
        uint64_t address{};
        uint32_t room{};
        uint32_t used{};

        // Where the last event begins.
        uint32_t last{};

        // An event had no room any more, and none is added from then on.
        bool is_full{};

        friend auto fields_of(archive::is<measurement_log> auto& value)
        {
            auto& [address, room, used, last, is_full] = value;
            return std::tie(address, room, used, last, is_full);
        }
    };

    struct measured_boot
    {
        // With the digests of every bank, and as the TPMs before 2.0 had it.
        measurement_log log{};
        measurement_log sha1_log{};

        // The table with the events since a program has asked for the log.
        measurement_log final_events{};
        uint64_t final_count{};
        bool was_read{};

        bool has_partition_table{};
        uint32_t boot_attempts{};
        std::vector<std::vector<uint8_t>> authorities{};

        // How the TPM answered the wish for other banks, where there was one before this start.
        std::optional<uint32_t> answer_to_wish{};

        friend auto fields_of(archive::is<measured_boot> auto& value)
        {
            auto& [log, sha1_log, final_events, final_count, was_read, has_partition_table, boot_attempts, authorities, answer_to_wish] =
                value;

            return std::tie(
                log,
                sha1_log,
                final_events,
                final_count,
                was_read,
                has_partition_table,
                boot_attempts,
                authorities,
                answer_to_wish
            );
        }
    };
}
