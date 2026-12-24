#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sogen::uefi
{
    // EFI_LOAD_OPTION (UEFI 2.10, 3.1.3): the value of a Boot####, Driver#### or SysPrep#### variable.
    struct load_option
    {
        static constexpr uint32_t active = 1;
        static constexpr uint32_t force_reconnect = 2;

        // Of what kind a boot option is: only one of the kind zero is started by its place in the order.
        static constexpr uint32_t category = 0x1F00;

        uint32_t attributes{};
        std::u16string description{};

        // The device path of the image, with the end of the path.
        std::vector<std::byte> path{};

        // What the image gets as its load options.
        std::vector<std::byte> data{};
    };

    // The file a firmware starts from a drive that no option names a file of (UEFI 2.10, 3.5.1.1).
    constexpr std::u16string_view file_of_a_drive = u"\\EFI\\BOOT\\BOOTX64.EFI";

    // A bit of OsIndications (UEFI 2.10, 8.5.4): the next start is to be by the platform's recovery.
    constexpr uint8_t start_platform_recovery = 0x40;

    std::optional<load_option> read_load_option(std::span<const std::byte> data);
    std::vector<std::byte> write_load_option(const load_option& option);
}
