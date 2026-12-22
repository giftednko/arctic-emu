#pragma once

#include <array>
#include <cstdint>

// The structures of the System Management BIOS reference specification (DSP0134, version 3.3) that describe this machine. A
// member that is a text has the number of one of the texts behind its structure, from one on, or none.
namespace sogen::uefi::smbios
{
    using text = uint8_t;

    constexpr uint8_t major_version = 3;
    constexpr uint8_t minor_version = 3;
    constexpr uint16_t no_handle = 0xFFFF;
    constexpr uint16_t no_error_information = 0xFFFE;

#pragma pack(push, 1)

    // The machine's own number, by which a server knows it again.
    constexpr std::array<uint8_t, 16> machine_identifier{0x43, 0x0E, 0x5A, 0x9D, 0x71, 0x2C, 0x5B, 0x4F,
                                                         0xA6, 0x18, 0x3E, 0xC7, 0x92, 0x0D, 0x64, 0xF1};

    struct entry_point_64
    {
        std::array<char, 5> anchor{'_', 'S', 'M', '3', '_'};
        uint8_t checksum{};
        uint8_t length{sizeof(entry_point_64)};
        uint8_t major{major_version};
        uint8_t minor{minor_version};
        uint8_t document_revision{};
        uint8_t entry_point_revision{1};
        uint8_t reserved{};
        uint32_t greatest_table_size{};
        uint64_t table{};
    };

    struct entry_point_32
    {
        std::array<char, 4> anchor{'_', 'S', 'M', '_'};
        uint8_t checksum{};
        uint8_t length{sizeof(entry_point_32)};
        uint8_t major{major_version};
        uint8_t minor{minor_version};
        uint16_t greatest_structure_size{};
        uint8_t entry_point_revision{};
        std::array<uint8_t, 5> formatted_area{};
        // The checksum of the rest begins here.
        std::array<char, 5> intermediate_anchor{'_', 'D', 'M', 'I', '_'};
        uint8_t intermediate_checksum{};
        uint16_t table_size{};
        uint32_t table{};
        uint16_t structure_count{};
        uint8_t decimal_revision{major_version << 4 | minor_version};
    };

    struct header
    {
        uint8_t type{};
        uint8_t length{};
        uint16_t handle{};
    };

    struct firmware_information
    {
        static constexpr uint8_t type = 0;
        static constexpr uint64_t has_pci = 1ULL << 7;
        static constexpr uint64_t selects_boot_device = 1ULL << 16;
        static constexpr uint8_t has_acpi = 1;
        static constexpr uint8_t has_uefi = 1 << 3;
        static constexpr uint8_t is_virtual_machine = 1 << 4;

        header head{};
        text vendor{};
        text version{};
        uint16_t starting_segment{};
        text release_date{};
        // In units of 64 KiB, less one.
        uint8_t rom_size{};
        uint64_t characteristics{};
        std::array<uint8_t, 2> more_characteristics{};
        uint8_t major_release{};
        uint8_t minor_release{};
        uint8_t controller_major_release{};
        uint8_t controller_minor_release{};
        uint16_t extended_rom_size{};
    };

    struct system_information
    {
        static constexpr uint8_t type = 1;
        static constexpr uint8_t power_switch = 6;

        header head{};
        text manufacturer{};
        text product{};
        text version{};
        text serial_number{};
        std::array<uint8_t, 16> identifier{};
        uint8_t wake_up_type{};
        text sku{};
        text family{};
    };

    struct baseboard
    {
        static constexpr uint8_t type = 2;
        static constexpr uint8_t is_motherboard = 1;
        static constexpr uint8_t motherboard = 10;

        header head{};
        text manufacturer{};
        text product{};
        text version{};
        text serial_number{};
        text asset_tag{};
        uint8_t features{};
        text location{};
        uint16_t enclosure{};
        uint8_t board_type{};
        uint8_t contained_count{};
    };

    struct enclosure
    {
        static constexpr uint8_t type = 3;
        static constexpr uint8_t desktop = 3;
        static constexpr uint8_t safe = 3;
        static constexpr uint8_t no_security = 3;

        header head{};
        text manufacturer{};
        uint8_t enclosure_type{};
        text version{};
        text serial_number{};
        text asset_tag{};
        uint8_t boot_state{};
        uint8_t power_supply_state{};
        uint8_t thermal_state{};
        uint8_t security_status{};
        uint32_t vendor_defined{};
        uint8_t height{};
        uint8_t power_cords{};
        uint8_t element_count{};
        uint8_t element_length{};
        text sku{};
    };

    struct processor
    {
        static constexpr uint8_t type = 4;
        static constexpr uint8_t central_processor = 3;
        static constexpr uint8_t unknown_family = 2;
        static constexpr uint8_t populated_and_enabled = 0x41;
        static constexpr uint8_t no_upgrade = 6;
        static constexpr uint16_t has_64_bits = 1 << 2;
        static constexpr uint16_t protects_from_execution = 1 << 5;
        static constexpr uint16_t runs_guests = 1 << 6;

        header head{};
        text socket{};
        uint8_t processor_type{};
        uint8_t family{};
        text manufacturer{};
        // EAX and EDX of CPUID's leaf 1.
        std::array<uint32_t, 2> identifier{};
        text version{};
        uint8_t voltage{};
        uint16_t bus_megahertz{};
        uint16_t greatest_megahertz{};
        uint16_t megahertz{};
        uint8_t status{};
        uint8_t upgrade{};
        std::array<uint16_t, 3> caches{no_handle, no_handle, no_handle};
        text serial_number{};
        text asset_tag{};
        text part_number{};
        uint8_t core_count{};
        uint8_t enabled_core_count{};
        uint8_t thread_count{};
        uint16_t characteristics{};
        uint16_t family_2{};
        uint16_t core_count_2{};
        uint16_t enabled_core_count_2{};
        uint16_t thread_count_2{};
    };

    struct cache
    {
        static constexpr uint8_t type = 7;
        static constexpr uint16_t is_enabled = 1 << 7;
        static constexpr uint16_t writes_back = 1 << 8;
        static constexpr uint16_t unknown_memory = 1 << 1;
        static constexpr uint8_t unknown_correction = 2;
        static constexpr uint8_t unknown_associativity = 2;
        static constexpr uint8_t fully_associative = 6;
        static constexpr uint8_t unified = 5;

        header head{};
        text socket{};
        uint16_t configuration{};
        // In KiB, both twice.
        uint16_t greatest_size{};
        uint16_t size{};
        uint16_t possible_memory{};
        uint16_t memory{};
        uint8_t nanoseconds{};
        uint8_t error_correction{};
        uint8_t kind{};
        uint8_t associativity{};
        uint32_t greatest_size_2{};
        uint32_t size_2{};
    };

    struct memory_array
    {
        static constexpr uint8_t type = 16;
        static constexpr uint8_t on_the_board = 3;
        static constexpr uint8_t system_memory = 3;
        static constexpr uint8_t no_correction = 3;

        header head{};
        uint8_t location{};
        uint8_t use{};
        uint8_t error_correction{};
        uint32_t greatest_kibibytes{};
        uint16_t error_information{no_error_information};
        uint16_t device_count{};
        uint64_t extended_greatest_bytes{};
    };

    struct memory_device
    {
        static constexpr uint8_t type = 17;
        static constexpr uint8_t dimm = 9;
        static constexpr uint8_t ddr4 = 0x1A;
        static constexpr uint16_t synchronous = 1 << 7;

        header head{};
        uint16_t array{};
        uint16_t error_information{no_error_information};
        uint16_t total_width{};
        uint16_t data_width{};
        uint16_t mebibytes{};
        uint8_t form_factor{};
        uint8_t device_set{};
        text locator{};
        text bank{};
        uint8_t memory_type{};
        uint16_t type_detail{};
        uint16_t speed{};
        text manufacturer{};
        text serial_number{};
        text asset_tag{};
        text part_number{};
        uint8_t attributes{};
        uint32_t extended_mebibytes{};
        uint16_t configured_speed{};
        std::array<uint16_t, 3> millivolts{};
    };

    struct mapped_memory_array
    {
        static constexpr uint8_t type = 19;

        header head{};
        uint32_t first_kibibyte{};
        uint32_t last_kibibyte{};
        uint16_t array{};
        uint8_t partition_width{};
        uint64_t extended_first{};
        uint64_t extended_last{};
    };

    struct boot_information
    {
        static constexpr uint8_t type = 32;

        header head{};
        std::array<uint8_t, 6> reserved{};
        // Zero for a start without an error.
        uint8_t status{};
    };

    struct end_of_table
    {
        static constexpr uint8_t type = 127;

        header head{};
    };

#pragma pack(pop)

    static_assert(sizeof(entry_point_64) == 0x18 && sizeof(entry_point_32) == 0x1F);
    static_assert(sizeof(firmware_information) == 0x1A && sizeof(system_information) == 0x1B && sizeof(baseboard) == 0x0F);
    static_assert(sizeof(enclosure) == 0x16 && sizeof(processor) == 0x30 && sizeof(cache) == 0x1B);
    static_assert(sizeof(memory_array) == 0x17 && sizeof(memory_device) == 0x28 && sizeof(mapped_memory_array) == 0x1F);
    static_assert(sizeof(boot_information) == 0x0B && sizeof(end_of_table) == 4);
}
