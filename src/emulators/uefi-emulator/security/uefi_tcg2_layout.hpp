#pragma once

#include "../uefi_layout.hpp"

// The measured boot: EFI_TCG2_PROTOCOL (TCG EFI Protocol Specification for the family 2.0, revision 13, with its errata
// 0.6), and the firmware's own measurements with their log (TCG PC Client Platform Firmware Profile 1.05).
namespace sogen::uefi::tcg2
{
    constexpr std::array<std::string_view, 7> names{
        "GetCapability",
        "GetEventLog",
        "HashLogExtendEvent",
        "SubmitCommand",
        "GetActivePcrBanks",
        "SetActivePcrBanks",
        "GetResultOfSetActivePcrBanks",
    };

    constexpr uint64_t size = names.size() * 8;

    struct version
    {
        uint8_t major{1};
        uint8_t minor{1};
    };

    // EFI_TCG2_BOOT_SERVICE_CAPABILITY. The last two members came with version 1.1.
    struct capability
    {
        uint8_t size{sizeof(capability)};
        version structure{};
        version protocol{};
        uint32_t hash_algorithms{};
        uint32_t event_logs{};
        uint8_t has_tpm{1};
        uint16_t largest_command{};
        uint16_t largest_response{};
        uint32_t manufacturer{};
        uint32_t bank_count{};
        uint32_t active_banks{};
    };

    constexpr uint8_t size_of_version_1_0 = offsetof(capability, bank_count);

    constexpr uint32_t log_of_sha1 = 1;
    constexpr uint32_t log_of_all_banks = 2;

    constexpr uint64_t extend_only = 0x01;
    constexpr uint64_t is_image = 0x10;

    // EFI_TCG2_EVENT, which has no gaps.
    namespace event
    {
        constexpr uint64_t whole_size = 0;
        constexpr uint64_t header_size = 4;
        constexpr uint64_t header_version = 8;
        constexpr uint64_t pcr = 10;
        constexpr uint64_t type = 14;
        constexpr uint64_t data = 18;

        constexpr uint32_t header_bytes = data - header_size;
        constexpr uint16_t current_version = 1;
    }

    // The operation of the physical presence interface that GetResultOfSetActivePcrBanks tells of.
    constexpr uint32_t set_banks_operation = 23;

    // EFI_TCG2_FINAL_EVENTS_TABLE: its version, the number of its events, and the events.
    namespace final_events
    {
        constexpr uint64_t version = 0;
        constexpr uint64_t count = 8;
        constexpr uint64_t events = 16;
        constexpr uint64_t current_version = 1;
    }

    // What the firmware has room for.
    constexpr uint32_t log_size = 0x10000;
    constexpr uint32_t final_events_size = 0x8000;

    namespace event_type
    {
        constexpr uint32_t no_action = 0x03;
        constexpr uint32_t separator = 0x04;
        constexpr uint32_t firmware_version = 0x08;
        constexpr uint32_t driver_configuration = 0x80000001;
        constexpr uint32_t boot_application = 0x80000003;
        constexpr uint32_t boot_driver = 0x80000004;
        constexpr uint32_t runtime_driver = 0x80000005;
        constexpr uint32_t partition_table = 0x80000006;
        constexpr uint32_t action = 0x80000007;
        constexpr uint32_t firmware_code = 0x8000000A;
        constexpr uint32_t handed_over_tables = 0x8000000B;
        constexpr uint32_t boot_variable = 0x8000000C;
        constexpr uint32_t authority = 0x800000E0;
    }

    // What has which PCR (3.3.4 of the profile).
    namespace pcr
    {
        constexpr uint32_t firmware = 0;
        constexpr uint32_t configuration = 1;
        constexpr uint32_t drivers = 2;
        constexpr uint32_t boot_manager = 4;
        constexpr uint32_t boot_data = 5;
        constexpr uint32_t secure_boot = 7;

        constexpr uint32_t count = 24;
    }

    namespace actions
    {
        constexpr std::string_view starts_option{"Calling EFI Application from Boot Option"};
        constexpr std::string_view option_is_over{"Returning from EFI Application from Boot Option"};
        constexpr std::string_view leaves_boot_services{"Exit Boot Services Invocation"};
        constexpr std::string_view has_left{"Exit Boot Services Returned with Success"};
        constexpr std::string_view has_not_left{"Exit Boot Services Returned with Failure"};
    }

    // The first event of the log says what the others are like (TCG_EfiSpecIDEvent).
    namespace log_header
    {
        constexpr std::array<char, 16>
            signature{'S', 'p', 'e', 'c', ' ', 'I', 'D', ' ', 'E', 'v', 'e', 'n', 't', '0', '3', '\0'};

        constexpr uint32_t is_client = 0;
        constexpr uint8_t minor = 0;
        constexpr uint8_t major = 2;
        constexpr uint8_t revision = 105;
        constexpr uint8_t numbers_have_64_bits = 2;
    }

    // The firmware's own variable with the PCR banks a program wants from the next start on.
    constexpr guid own_variables{0x6A1D5E02, 0x9C37, 0x4B8E, {0xA4, 0x61, 0x0F, 0x72, 0xC3, 0x58, 0xD9, 0x1B}};
    constexpr std::u16string_view wanted_banks{u"WantedPcrBanks"};
}
