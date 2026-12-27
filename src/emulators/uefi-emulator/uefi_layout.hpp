#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <cstring>
#include <string_view>

// The tables, protocols and constants of the UEFI specification (2.10) that the emulated firmware hands to a boot
// program, as they lie in memory on x64.

namespace sogen::uefi
{
    struct guid
    {
        uint32_t data1{};
        uint16_t data2{};
        uint16_t data3{};
        std::array<uint8_t, 8> data4{};

        constexpr guid() = default;

        constexpr guid(
            const uint32_t first,
            const uint16_t second,
            const uint16_t third,
            const std::array<uint8_t, 8>& rest
        )
            : data1(first),
              data2(second),
              data3(third),
              data4(rest)
        {
        }

        auto operator<=>(const guid&) const = default;
    };

    static_assert(sizeof(guid) == 16);

    using status = uint64_t;

    constexpr status error_bit = 0x8000000000000000ULL;
    constexpr status success = 0;
    constexpr status load_error = error_bit | 1;
    constexpr status invalid_parameter = error_bit | 2;
    constexpr status unsupported = error_bit | 3;
    constexpr status bad_buffer_size = error_bit | 4;
    constexpr status buffer_too_small = error_bit | 5;
    constexpr status not_ready = error_bit | 6;
    constexpr status device_error = error_bit | 7;
    constexpr status write_protected = error_bit | 8;
    constexpr status out_of_resources = error_bit | 9;
    constexpr status no_media = error_bit | 12;
    constexpr status media_changed = error_bit | 13;
    constexpr status not_found = error_bit | 14;
    constexpr status volume_corrupted = error_bit | 10;
    constexpr status volume_full = error_bit | 11;
    constexpr status access_denied = error_bit | 15;
    constexpr status no_response = error_bit | 16;
    constexpr status no_mapping = error_bit | 17;
    constexpr status timeout = error_bit | 18;
    constexpr status not_started = error_bit | 19;
    constexpr status already_started = error_bit | 20;
    constexpr status aborted = error_bit | 21;
    constexpr status icmp_error = error_bit | 22;
    constexpr status tftp_error = error_bit | 23;
    constexpr status security_violation = error_bit | 26;
    constexpr status end_of_file = error_bit | 31;
    constexpr status invalid_language = error_bit | 32;
    constexpr status http_error = error_bit | 35;
    constexpr status network_unreachable = error_bit | 100;
    constexpr status host_unreachable = error_bit | 101;
    constexpr status protocol_unreachable = error_bit | 102;
    constexpr status port_unreachable = error_bit | 103;

    constexpr status connection_fin = error_bit | 104;
    constexpr status connection_reset = error_bit | 105;
    constexpr status connection_refused = error_bit | 106;

    constexpr uint64_t page_size = 0x1000;

    enum class memory_type : uint32_t
    {
        reserved_memory = 0,
        loader_code = 1,
        loader_data = 2,
        boot_services_code = 3,
        boot_services_data = 4,
        runtime_services_code = 5,
        runtime_services_data = 6,
        conventional_memory = 7,
        unusable_memory = 8,
        acpi_reclaim_memory = 9,
        acpi_memory_nvs = 10,
        memory_mapped_io = 11,
        memory_mapped_io_port_space = 12,
        pal_code = 13,
        persistent_memory = 14,
    };

    using enum memory_type;

    constexpr uint32_t memory_type_count = 15;

    // AllocatePages
    constexpr uint32_t allocate_any_pages = 0;
    constexpr uint32_t allocate_max_address = 1;
    constexpr uint32_t allocate_address = 2;

    // EFI_MEMORY_DESCRIPTOR. The firmware reports a descriptor size larger than the structure, as real firmware
    // does, so that a program steps through the map by the size it is told.
    namespace memory_descriptor
    {
        constexpr uint64_t type = 0x00;
        constexpr uint64_t physical_start = 0x08;
        constexpr uint64_t virtual_start = 0x10;
        constexpr uint64_t number_of_pages = 0x18;
        constexpr uint64_t attribute = 0x20;
        constexpr uint64_t reported_size = 0x30;
        constexpr uint32_t version = 1;
    }

    // What memory can be: uncached, write-combined, write-through and write-back.
    constexpr uint64_t memory_uc = 0x1;
    constexpr uint64_t memory_wc = 0x2;
    constexpr uint64_t memory_wt = 0x4;
    constexpr uint64_t memory_wb = 0x8;

    // And what it is protected from: being executed, and being written.
    constexpr uint64_t memory_xp = 0x4000;
    constexpr uint64_t memory_ro = 0x20000;
    constexpr uint64_t memory_runtime = 0x8000000000000000ULL;

    constexpr bool is_runtime(const memory_type type)
    {
        return type == runtime_services_code || type == runtime_services_data;
    }

    // EFI_TABLE_HEADER
    namespace table_header
    {
        constexpr uint64_t signature = 0x00;
        constexpr uint64_t revision = 0x08;
        constexpr uint64_t header_size = 0x0C;
        constexpr uint64_t crc32 = 0x10;
        constexpr uint64_t size = 0x18;
    }

    constexpr uint32_t specification_revision = (2U << 16) | 100;

    namespace system_table
    {
        constexpr uint64_t signature = 0x5453595320494249ULL;
        constexpr uint64_t firmware_vendor = 0x18;
        constexpr uint64_t firmware_revision = 0x20;
        constexpr uint64_t console_in_handle = 0x28;
        constexpr uint64_t con_in = 0x30;
        constexpr uint64_t console_out_handle = 0x38;
        constexpr uint64_t con_out = 0x40;
        constexpr uint64_t standard_error_handle = 0x48;
        constexpr uint64_t std_err = 0x50;
        constexpr uint64_t runtime_services = 0x58;
        constexpr uint64_t boot_services = 0x60;
        constexpr uint64_t number_of_table_entries = 0x68;
        constexpr uint64_t configuration_table = 0x70;
        constexpr uint64_t size = 0x78;
    }

    // EFI_SYSTEM_TABLE_POINTER, which a debugger looks for at each multiple of 4 MiB
    namespace system_table_pointer
    {
        constexpr uint64_t alignment = 0x400000;
        constexpr uint64_t signature = 0x00;
        constexpr uint64_t system_table = 0x08;
        constexpr uint64_t crc32 = 0x10;
        constexpr uint64_t size = 0x18;
    }

    // EFI_DEBUG_IMAGE_INFO_TABLE_HEADER, the pointers it leads to, and what each of them leads to
    namespace debug_images
    {
        constexpr uint64_t update_status = 0x00;
        constexpr uint64_t count = 0x04;
        constexpr uint64_t entries = 0x08;
        constexpr uint64_t size = 0x10;
        constexpr uint32_t modified = 2;

        constexpr uint64_t type = 0x00;
        constexpr uint64_t loaded_image = 0x08;
        constexpr uint64_t handle = 0x10;
        constexpr uint64_t entry_size = 0x18;
        constexpr uint32_t normal_image = 1;
    }

    // EFI_MEMORY_ATTRIBUTES_TABLE
    namespace memory_attributes_table
    {
        constexpr uint64_t version = 0x00;
        constexpr uint64_t number_of_entries = 0x04;
        constexpr uint64_t descriptor_size = 0x08;
        constexpr uint64_t first_entry = 0x10;
        constexpr uint32_t version_value = 2;

        constexpr uint64_t size_for(const uint64_t entries)
        {
            return first_entry + entries * memory_descriptor::reported_size;
        }
    }

    // EFI_CAPSULE_HEADER and its flags
    namespace capsule
    {
        constexpr uint64_t header_size = 0x10;
        constexpr uint64_t flags = 0x14;
        constexpr uint64_t image_size = 0x18;
        constexpr uint64_t header_length = 0x1C;
        constexpr uint32_t persists_across_reset = 0x10000;
        constexpr uint32_t populates_system_table = 0x20000;
        constexpr uint32_t initiates_reset = 0x40000;

        // What this firmware takes of them at once.
        constexpr uint64_t largest = 0x1000000;
    }

    // EFI_RESET_TYPE
    constexpr uint32_t reset_warm = 1;

    // EFI_TIMESTAMP_PROPERTIES
    namespace timestamp_properties
    {
        constexpr uint64_t frequency = 0x00;
        constexpr uint64_t end_value = 0x08;
    }

    // EFI_CONFIGURATION_TABLE
    namespace configuration_table
    {
        constexpr uint64_t vendor_guid = 0x00;
        constexpr uint64_t vendor_table = 0x10;
        constexpr uint64_t size = 0x18;
    }

    // A Windows bitmap file: its header and the one of its picture.
    namespace bitmap
    {
        constexpr size_t signature = 0x00;
        constexpr size_t pixels = 0x0A;
        constexpr size_t width = 0x12;
        constexpr size_t height = 0x16;
        constexpr size_t bits_per_pixel = 0x1C;
        constexpr size_t compression = 0x1E;
        constexpr uint16_t signature_value = 0x4D42;
    }

    // The ACPI tables, as the ACPI specification 6.3 lays them out in its chapter 5.
    namespace acpi
    {
        constexpr std::string_view oem_id{"ARCTIC"};
        constexpr std::string_view oem_table_id{"ARCTIC  "};
        constexpr std::string_view creator_id{"ARCT"};
        constexpr uint8_t definition_block_revision = 2;

        // The root system description pointer. Its first checksum covers the 20 bytes ACPI 1.0 knew.
        namespace rsdp
        {
            constexpr uint64_t signature = 0x00;
            constexpr uint64_t checksum = 0x08;
            constexpr uint64_t oem_id = 0x09;
            constexpr uint64_t revision = 0x0F;
            constexpr uint64_t rsdt_address = 0x10;
            constexpr uint64_t first_size = 0x14;
            constexpr uint64_t length = 0x14;
            constexpr uint64_t xsdt_address = 0x18;
            constexpr uint64_t extended_checksum = 0x20;
            constexpr uint64_t size = 0x24;
            constexpr uint8_t current_revision = 2;
        }

        // The header every description table begins with.
        namespace header
        {
            constexpr uint64_t signature = 0x00;
            constexpr uint64_t length = 0x04;
            constexpr uint64_t revision = 0x08;
            constexpr uint64_t checksum = 0x09;

            constexpr uint64_t oem_id = 0x0A;
            constexpr uint64_t oem_table_id = 0x10;
            constexpr uint64_t oem_revision = 0x18;

            constexpr uint64_t creator_id = 0x1C;
            constexpr uint64_t creator_revision = 0x20;
            constexpr uint64_t size = 0x24;
        }

        // The firmware performance data table: a record that says where the times of the start are.
        namespace fpdt
        {
            constexpr uint8_t revision = 1;
            constexpr uint64_t record_type = 0x24;
            constexpr uint64_t record_length = 0x26;
            constexpr uint64_t record_revision = 0x27;
            constexpr uint64_t address = 0x2C;
            constexpr uint64_t size = 0x34;
            constexpr uint16_t pointer_to_times = 0;

            // The table of the times, in nanoseconds, with one record.
            namespace times
            {
                constexpr uint64_t length = 0x04;

                constexpr uint64_t record_type = 0x08;
                constexpr uint64_t record_length = 0x0A;
                constexpr uint64_t record_revision = 0x0B;

                constexpr uint64_t loader_loaded = 0x18;
                constexpr uint64_t loader_started = 0x20;
                constexpr uint64_t exit_begun = 0x28;
                constexpr uint64_t exit_over = 0x30;
                constexpr uint64_t size = 0x38;
                constexpr uint16_t basic_record = 2;
                constexpr uint8_t basic_revision = 2;
            }
        }

        // The boot graphics resource table: the picture the firmware shows while the machine starts.
        namespace bgrt
        {
            constexpr uint64_t version = 0x24;
            constexpr uint64_t status = 0x26;
            constexpr uint64_t image_address = 0x28;
            constexpr uint64_t image_left = 0x30;
            constexpr uint64_t image_top = 0x34;
            constexpr uint64_t size = 0x38;
            constexpr uint8_t is_displayed = 1;
        }

        // The fixed description table ("FACP")
        namespace fadt
        {
            constexpr uint64_t firmware_ctrl = 0x24;
            constexpr uint64_t dsdt = 0x28;
            constexpr uint64_t preferred_profile = 0x2D;
            constexpr uint64_t sci_interrupt = 0x2E;
            constexpr uint64_t pm1a_event_block = 0x38;
            constexpr uint64_t pm1a_control_block = 0x40;
            constexpr uint64_t pm_timer_block = 0x4C;
            constexpr uint64_t pm1_event_length = 0x58;
            constexpr uint64_t pm1_control_length = 0x59;
            constexpr uint64_t pm_timer_length = 0x5B;
            constexpr uint64_t level2_latency = 0x60;
            constexpr uint64_t level3_latency = 0x62;
            constexpr uint64_t iapc_boot_arch = 0x6D;
            constexpr uint64_t flags = 0x70;
            constexpr uint64_t reset_register = 0x74;
            constexpr uint64_t reset_value = 0x80;

            // Of the clock's memory the bytes with the day and the month of the alarm, and the one with the century.
            constexpr uint64_t day_alarm = 0x6A;
            constexpr uint64_t century = 0x6C;
            constexpr uint64_t minor_version = 0x83;
            constexpr uint64_t x_dsdt = 0x8C;
            constexpr uint64_t x_pm1a_event_block = 0x94;
            constexpr uint64_t x_pm1a_control_block = 0xAC;
            constexpr uint64_t x_pm_timer_block = 0xD0;
            constexpr uint64_t size = 0x114;
            constexpr uint8_t revision = 6;
            constexpr uint8_t minor_revision = 3;

            constexpr uint8_t desktop = 1;

            // The least latencies, in microseconds, by which a machine says that its processor has no state C2 and no
            // C3.
            constexpr uint16_t no_level2 = 101;
            constexpr uint16_t no_level3 = 1001;

            constexpr uint32_t wbinvd = 1U << 0;
            constexpr uint32_t proc_c1 = 1U << 2;

            // No button of the fixed hardware for sleep; the one for power is there, as this flag left out says.
            constexpr uint32_t no_power_button = 1U << 4;
            constexpr uint32_t no_sleep_button = 1U << 5;
            constexpr uint32_t timer_of_32_bits = 1U << 8;
            constexpr uint32_t reset_register_supported = 1U << 10;

            // Devices of the old bus a user can see, as the serial port is one.
            constexpr uint16_t legacy_devices = 1U << 0;
            constexpr uint16_t keyboard_controller = 1U << 1;
            constexpr uint16_t vga_not_present = 1U << 2;
        }

        // The table of the configuration space in memory ("MCFG"), with its one entry: the address, the segment and the
        // first bus, which are 0, and the last bus.
        namespace mcfg
        {
            constexpr uint64_t address = 0x2C;
            constexpr uint64_t last_bus = 0x37;
            constexpr uint64_t size = 0x3C;
            constexpr uint8_t revision = 1;
        }

        // How a table names a register: the kind of address space, the width and the offset of the register in
        // bits, the size of an access, and the address.
        namespace generic_address
        {
            constexpr uint64_t space = 0x00;
            constexpr uint64_t bit_width = 0x01;
            constexpr uint64_t access_size = 0x03;
            constexpr uint64_t address = 0x04;
            constexpr uint8_t ports = 1;
            constexpr uint8_t bytes = 1;
            constexpr uint8_t words = 2;
            constexpr uint8_t double_words = 3;
        }

        // The multiple APIC description table ("APIC") and its entry for the local APIC of a processor
        namespace madt
        {
            constexpr uint64_t local_apic_address = 0x24;
            constexpr uint64_t flags = 0x28;
            constexpr uint64_t size = 0x2C;
            constexpr uint8_t revision = 5;
            constexpr uint32_t default_local_apic_address = 0xFEE00000;

            // The pair of old interrupt controllers is there too.
            constexpr uint32_t legacy_controllers = 1;

            namespace local_apic
            {
                constexpr uint64_t type = 0x00;
                constexpr uint64_t length = 0x01;
                constexpr uint64_t processor_uid = 0x02;
                constexpr uint64_t apic_id = 0x03;
                constexpr uint64_t flags = 0x04;
                constexpr uint64_t size = 0x08;
                constexpr uint8_t type_value = 0;
                constexpr uint32_t enabled = 1;
            }

            // The entry for an I/O APIC, whose first line is the global system interrupt of its base.
            namespace io_apic
            {
                constexpr uint64_t type = 0x00;
                constexpr uint64_t length = 0x01;
                constexpr uint64_t id = 0x02;
                constexpr uint64_t address = 0x04;
                constexpr uint64_t interrupt_base = 0x08;
                constexpr uint64_t size = 0x0C;
                constexpr uint8_t type_value = 1;
            }

            // The entry for a line of the PC's old interrupt controller that is not an edge of its own number:
            // the line, the global system interrupt it is, and how it signals.
            namespace interrupt_override
            {
                constexpr uint64_t type = 0x00;
                constexpr uint64_t length = 0x01;
                constexpr uint64_t source = 0x03;
                constexpr uint64_t interrupt = 0x04;
                constexpr uint64_t flags = 0x08;
                constexpr uint64_t size = 0x0A;
                constexpr uint8_t type_value = 2;
                constexpr uint16_t level_active_high = 0xD;
            }

            // The entry for the line of a processor's local APIC that non-maskable interrupts come on.
            namespace local_apic_nmi
            {
                constexpr uint64_t type = 0x00;
                constexpr uint64_t length = 0x01;
                constexpr uint64_t processor_uid = 0x02;
                constexpr uint64_t local_line = 0x05;
                constexpr uint64_t size = 0x06;
                constexpr uint8_t type_value = 4;
                constexpr uint8_t every_processor = 0xFF;
            }
        }

        // The table of the high precision event timer ("HPET"), which names the timer's registers by a generic
        // address: the kind of address space, three bytes of widths, and the address.
        namespace hpet
        {
            constexpr uint64_t block_id = 0x24;
            constexpr uint64_t address_space = 0x28;
            constexpr uint64_t register_bits = 0x29;
            constexpr uint64_t address = 0x2C;
            constexpr uint64_t number = 0x34;
            constexpr uint64_t minimum_tick = 0x35;
            constexpr uint64_t size = 0x38;
            constexpr uint8_t revision = 1;
        }

        // The firmware's control structure ("FACS")
        namespace facs
        {
            constexpr uint64_t signature = 0x00;
            constexpr uint64_t length = 0x04;
            constexpr uint64_t version = 0x20;
            constexpr uint64_t size = 0x40;
            constexpr uint8_t current_version = 2;
        }
    }

    // The machine's time is counted in nanoseconds, and its time stamp counter makes three ticks in each.
    constexpr uint64_t timestamp_ticks_per_nanosecond = 3;

    constexpr uint64_t interrupt_flag = 0x200;

    // The clock of the firmware: the vector EDK II has the timer of a PC interrupt with, and the time from tick to tick
    // in nanoseconds.
    namespace firmware_timer
    {
        constexpr uint8_t vector = 0x68;
        constexpr uint64_t tick = 1'000'000;
        constexpr uint64_t gate_size = 16;
        constexpr uint16_t code_selector = 0x38;
    }

    // The registers of the local APIC, as the Intel manual has them (volume 3, "Local APIC").
    namespace apic
    {
        constexpr uint64_t address = 0xFEE00000;
        constexpr uint64_t id = 0x20;
        constexpr uint64_t version = 0x30;
        constexpr uint64_t task_priority = 0x80;
        constexpr uint64_t processor_priority = 0xA0;
        constexpr uint64_t end_of_interrupt = 0xB0;
        constexpr uint64_t logical_destination = 0xD0;
        constexpr uint64_t destination_format = 0xE0;
        constexpr uint64_t spurious = 0xF0;
        constexpr uint64_t in_service = 0x100;
        constexpr uint64_t trigger_mode = 0x180;
        constexpr uint64_t requested = 0x200;
        constexpr uint64_t error_status = 0x280;
        constexpr uint64_t lvt_machine_check = 0x2F0;
        constexpr uint64_t command_low = 0x300;
        constexpr uint64_t command_high = 0x310;

        constexpr uint64_t lvt_timer = 0x320;
        constexpr uint64_t lvt_thermal = 0x330;
        constexpr uint64_t lvt_performance = 0x340;
        constexpr uint64_t lvt_lint0 = 0x350;
        constexpr uint64_t lvt_lint1 = 0x360;
        constexpr uint64_t lvt_error = 0x370;

        constexpr uint64_t initial_count = 0x380;
        constexpr uint64_t current_count = 0x390;
        constexpr uint64_t divide = 0x3E0;

        // The registers of older models that this one has no use for, and says nothing against.
        constexpr uint64_t arbitration_priority = 0x90;
        constexpr uint64_t remote_read = 0xC0;

        // The bits of an entry of the local vector table that can be written: the vector and the mask, and as the entry
        // has them the delivery mode, the polarity and the trigger mode of a line, and the mode of the timer.
        constexpr uint32_t lvt_timer_bits = 0x000700FF;
        constexpr uint32_t lvt_sensor_bits = 0x000107FF;
        constexpr uint32_t lvt_line_bits = 0x0001A7FF;
        constexpr uint32_t lvt_error_bits = 0x000100FF;
        constexpr uint32_t command_bits = 0x000CCFFF;

        // A write of a device that is an interrupt: the addresses, with the processor it is for and how that is named,
        // and of what is written the bit for one by its level.
        namespace message
        {
            constexpr uint32_t address_mask = 0xFFF00000;
            constexpr uint32_t address_value = 0xFEE00000;
            constexpr uint32_t destination_shift = 12;
            constexpr uint32_t logical_destination = 0x4;
            constexpr uint32_t by_level = 0x8000;
        }

        // The spurious vector register's bit that has the APIC on.
        constexpr uint32_t software_enabled = 0x100;

        // The vectors below this one are the processor's own, and the errors it is to send one, to be given one, and to
        // touch a register that is not there.
        constexpr uint32_t first_vector = 16;
        constexpr uint32_t sent_illegal_vector = 0x20;
        constexpr uint32_t received_illegal_vector = 0x40;
        constexpr uint32_t illegal_register = 0x80;

        // What a firmware leaves for a system without a use for the APIC, "virtual wire": the APIC on, with a spurious
        // vector, its first local line the old interrupt controllers', and its second one the non-maskable interrupt's.
        constexpr uint32_t firmware_spurious = 0x10F;
        constexpr uint32_t firmware_lint0 = 0x700;
        constexpr uint32_t firmware_lint1 = 0x400;

        // Version 0x15 with seven entries in the local vector table.
        constexpr uint32_t version_value = 0x00060015;
    }

    // The I/O APIC: a register that selects and a window to what is selected (Intel 82093AA).
    namespace io_apic
    {
        constexpr uint64_t address = 0xFEC00000;
        constexpr uint64_t select = 0x00;
        constexpr uint64_t window = 0x10;

        // The chipset's register that ends the interrupts of a vector here.
        constexpr uint64_t end_of_interrupt = 0x40;
        constexpr uint32_t id = 0;
        constexpr uint32_t version = 1;
        constexpr uint32_t arbitration = 2;
        constexpr uint32_t first_redirection = 0x10;
        constexpr size_t lines = 24;
        constexpr uint8_t the_id = 1;

        // Version 0x20, and the number of the last line.
        constexpr uint32_t version_value = 0x00170020;
        constexpr uint64_t redirection_bits = 0xFF0000000001FFFF;
    }

    // The high precision event timer (IA-PC HPET specification 1.0a).
    namespace hpet
    {
        constexpr uint64_t address = 0xFED00000;
        constexpr uint64_t size = 0x400;
        constexpr uint64_t capabilities = 0x000;
        constexpr uint64_t configuration = 0x010;
        constexpr uint64_t interrupt_status = 0x020;
        constexpr uint64_t main_counter = 0x0F0;
        constexpr uint64_t first_timer = 0x100;

        constexpr uint64_t timer_size = 0x20;
        constexpr uint64_t timer_configuration = 0x00;
        constexpr uint64_t timer_comparator = 0x08;

        constexpr size_t timers = 3;
        constexpr uint64_t nanoseconds_per_tick = 10;

        // Revision 1, the number of the last timer, a counter of 64 bits, the legacy routes, a vendor, and in the
        // upper half the period of a tick in femtoseconds.
        constexpr uint64_t capabilities_value = (nanoseconds_per_tick * 1'000'000 << 32) | (0x8086ULL << 16) | 0x8000
            | 0x2000 | ((timers - 1) << 8) | 1;

        // A timer can be periodic and has 64 bits; the upper half says which lines of the I/O APIC it can take.
        constexpr uint64_t timer_capabilities = (0x00FFFFFCULL << 32) | 0x30;
        constexpr uint64_t timer_writable = 0x3F4E;

        // The general configuration: the counter runs, and the first two timers take the lines of the PC's timer and
        // clock.
        constexpr uint64_t enabled = 1;
        constexpr uint64_t legacy_routes = 2;
    }

    // The power management registers of ACPI's fixed hardware (ACPI 6.5, 4.8.1), at the ports the chipset of a PC
    // has them at: the events that have happened, the events that interrupt, the control register, and a timer of
    // 32 bits that counts 3.579545 MHz.
    namespace power
    {
        constexpr uint16_t base = 0x1800;
        constexpr uint16_t status = 0x0;
        constexpr uint16_t enable = 0x2;
        constexpr uint16_t control = 0x4;
        constexpr uint16_t timer = 0x8;
        constexpr uint16_t size = 0xC;
        constexpr uint64_t timer_frequency = 3'579'545;

        // The event of the timer: the highest bit of its counter has changed.
        constexpr uint16_t timer_event = 0x0001;

        // The event of the power button: it was pressed.
        constexpr uint16_t power_button_event = 0x0100;

        // The event of the clock: its interrupt has come.
        constexpr uint16_t clock_event = 0x0400;

        // The type of sleep the namespace names for S5, the machine switched off.
        constexpr uint8_t off_type = 5;

        // The timer, the global lock, the two buttons and the alarm of the clock; a status register also has the bus
        // master and the wake.
        constexpr uint16_t enable_bits = 0x0721;
        constexpr uint16_t status_bits = 0x8731;

        // The control register: ACPI's interrupt is on, which it always is here; the reload of the bus master; the
        // type of sleep and the bit that begins it.
        constexpr uint16_t interrupt_enabled = 0x0001;
        constexpr uint16_t control_bits = 0x1C02;
        constexpr uint16_t sleep_type_shift = 10;
        constexpr uint16_t sleep_enable = 0x2000;

        // The line of ACPI's interrupt, a level.
        constexpr uint32_t interrupt_line = 9;

        // The chipset's reset control, a register of one byte between the two ports of the PCI configuration space:
        // the machine is reset when the bit for the processor goes from 0 to 1, a hard reset where the bit for the
        // system is set. The fixed table names the register with the value for that.
        constexpr uint16_t reset_port = 0xCF9;
        constexpr uint8_t reset_system = 0x02;
        constexpr uint8_t reset_processor = 0x04;
        constexpr uint8_t reset_bits = 0x0E;
        constexpr uint8_t reset_value = 0x06;
    }

    // The keyboard controller of a PC (the 8042 of the AT) behind its two ports, with a keyboard on its first port
    // and a mouse on its second, each with a line of its own for its interrupt.
    namespace input
    {
        constexpr uint16_t data_port = 0x60;
        constexpr uint16_t command_port = 0x64;
        constexpr uint32_t keyboard_line = 1;
        constexpr uint32_t mouse_line = 12;

        // The status register: a byte waits to be read, and it is the mouse's; the self test has passed; the last
        // write was a command; the keyboard is not locked.
        constexpr uint8_t output_full = 0x01;
        constexpr uint8_t system_flag = 0x04;
        constexpr uint8_t command_written = 0x08;
        constexpr uint8_t keyboard_unlocked = 0x10;
        constexpr uint8_t output_from_mouse = 0x20;

        // The configuration byte: which device interrupts, which is switched off, and whether the keyboard's codes
        // of the second set are turned into those of the first.
        constexpr uint8_t keyboard_interrupts = 0x01;
        constexpr uint8_t mouse_interrupts = 0x02;
        constexpr uint8_t passed_self_test = 0x04;
        constexpr uint8_t keyboard_disabled = 0x10;
        constexpr uint8_t mouse_disabled = 0x20;
        constexpr uint8_t translation = 0x40;
        constexpr uint8_t configuration_bits = 0x77;

        // The commands of the controller.
        constexpr uint8_t read_configuration = 0x20;
        constexpr uint8_t write_configuration = 0x60;
        constexpr uint8_t disable_mouse = 0xA7;
        constexpr uint8_t enable_mouse = 0xA8;
        constexpr uint8_t test_mouse_port = 0xA9;
        constexpr uint8_t self_test = 0xAA;
        constexpr uint8_t test_keyboard_port = 0xAB;
        constexpr uint8_t disable_keyboard = 0xAD;
        constexpr uint8_t enable_keyboard = 0xAE;
        constexpr uint8_t read_input_lines = 0xC0;
        constexpr uint8_t read_output_lines = 0xD0;

        constexpr uint8_t write_output_lines = 0xD1;
        constexpr uint8_t write_keyboard_output = 0xD2;
        constexpr uint8_t write_mouse_output = 0xD3;
        constexpr uint8_t write_to_mouse = 0xD4;

        constexpr uint8_t pulse_reset = 0xFE;
        constexpr uint8_t self_test_passed = 0x55;

        // Of the output lines: the processor's reset, which is low for a reset, and the gate of address line 20.
        constexpr uint8_t reset_line = 0x01;
        constexpr uint8_t address_line_20 = 0x02;
        constexpr uint8_t keyboard_not_inhibited = 0x80;

        // What a device is told and what it answers.
        constexpr uint8_t set_lights = 0xED;
        constexpr uint8_t echo = 0xEE;
        constexpr uint8_t select_code_set = 0xF0;
        constexpr uint8_t identify = 0xF2;
        constexpr uint8_t set_rate = 0xF3;
        constexpr uint8_t enable = 0xF4;
        constexpr uint8_t disable = 0xF5;
        constexpr uint8_t set_defaults = 0xF6;
        constexpr uint8_t resend = 0xFE;
        constexpr uint8_t reset = 0xFF;
        constexpr uint8_t acknowledge = 0xFA;
        constexpr uint8_t test_passed = 0xAA;
        constexpr uint8_t extended_code = 0xE0;
        constexpr uint8_t release_code = 0xF0;
        constexpr std::array<uint8_t, 2> keyboard_identity{0xAB, 0x83};

        // What only a mouse is told.
        constexpr uint8_t scale_one_to_one = 0xE6;
        constexpr uint8_t scale_two_to_one = 0xE7;
        constexpr uint8_t set_resolution = 0xE8;
        constexpr uint8_t request_status = 0xE9;
        constexpr uint8_t stream_mode = 0xEA;
        constexpr uint8_t read_data = 0xEB;
        constexpr uint8_t end_wrap_mode = 0xEC;
        constexpr uint8_t wrap_mode = 0xEE;
        constexpr uint8_t remote_mode = 0xF0;
        constexpr uint8_t plain_mouse = 0x00;
        constexpr uint8_t wheel_mouse = 0x03;

        // The three rates in a row by which a driver asks a mouse to be one with a wheel.
        constexpr std::array<uint8_t, 3> wheel_knock{200, 100, 80};

        // The first byte of what a mouse reports: its buttons, a bit that is always set, and the signs of the two
        // movements.
        constexpr uint8_t left_button = 0x01;
        constexpr uint8_t right_button = 0x02;
        constexpr uint8_t middle_button = 0x04;
        constexpr uint8_t report_mark = 0x08;
        constexpr uint8_t moved_left = 0x10;
        constexpr uint8_t moved_down = 0x20;

        // And of its status: it reports by itself, and it scales two to one.
        constexpr uint8_t status_reporting = 0x20;
        constexpr uint8_t status_scaling = 0x10;
        constexpr uint8_t status_remote = 0x40;
    }

    // The PCI bus of the machine: the configuration space of its devices behind the two ports of the first
    // configuration mechanism (PCI Local Bus Specification 3.0, 3.2.2.3.2). On it are a host bridge, the chipset's
    // bridge to the devices of the old PC, and the chipset's SATA controller.
    namespace pci
    {
        constexpr uint16_t address_port = 0xCF8;
        constexpr uint16_t data_port = 0xCFC;
        constexpr uint32_t address_enabled = 0x80000000;
        constexpr size_t configuration_size = 0x100;
        constexpr size_t extended_configuration_size = 0x1000;

        // The same space in memory, with 4 KiB for each function of 256 buses, and the bridge's register that says
        // where it is.
        constexpr uint64_t configuration_memory = 0xE0000000;
        constexpr uint64_t configuration_memory_size = 0x10000000;
        constexpr uint64_t configuration_memory_on = 1;
        constexpr size_t configuration_memory_register = 0x60;

        constexpr size_t vendor_id = 0x00;
        constexpr size_t device_id = 0x02;
        constexpr size_t command = 0x04;
        constexpr size_t status = 0x06;
        constexpr size_t revision = 0x08;
        constexpr size_t interface = 0x09;
        constexpr size_t subclass = 0x0A;
        constexpr size_t base_class = 0x0B;
        constexpr size_t cache_line_size = 0x0C;
        constexpr size_t latency_timer = 0x0D;
        constexpr size_t header_type = 0x0E;
        constexpr size_t first_base_register = 0x10;
        constexpr size_t base_registers = 6;

        // The bit of a base address register that says its window is of ports.
        constexpr uint32_t window_of_ports = 0x1;
        constexpr uint32_t window_is_prefetchable = 0x8;
        constexpr size_t subsystem_vendor = 0x2C;
        constexpr size_t subsystem = 0x2E;
        constexpr size_t first_capability = 0x34;
        constexpr size_t interrupt_line = 0x3C;
        constexpr size_t interrupt_pin = 0x3D;

        // The command register: ports, memory, bus mastering, and the interrupt pin off.
        constexpr uint16_t ports_enabled = 0x1;
        constexpr uint16_t memory_enabled = 0x2;
        constexpr uint16_t master_enabled = 0x4;

        // In the kind of the header.
        constexpr uint8_t has_siblings = 0x80;
        constexpr uint16_t interrupt_disabled = 0x400;
        constexpr uint16_t command_bits = 0x407;
        constexpr uint16_t interrupt_pending = 0x8;
        constexpr uint8_t has_capabilities = 0x10;

        namespace power
        {
            constexpr uint8_t kind = 0x01;
            constexpr size_t abilities = 0x02;
            constexpr size_t control = 0x04;
            constexpr uint16_t version = 3;
            constexpr uint8_t state = 0x3;
            constexpr uint8_t keeps_all = 0x8;
        }

        namespace messages
        {
            constexpr uint8_t kind = 0x05;
            constexpr size_t control = 0x02;
            constexpr size_t address = 0x04;
            constexpr size_t data = 0x08;
            constexpr uint16_t enabled = 1;
            constexpr uint32_t address_bits = 0xFFFFFFFC;
        }

        constexpr uint16_t intel = 0x8086;
        constexpr uint8_t bridge_device = 0;
        constexpr uint16_t bridge_id = 0x29C0;
        constexpr uint8_t chipset_device = 0x1F;
        constexpr uint16_t old_devices_id = 0x2918;

        // Of the registers of the chipset's bridge (Intel I/O Controller Hub 9 datasheet, 13.1): where the ports of the
        // power management are, and that they are on.
        constexpr size_t power_ports_register = 0x40;
        constexpr size_t power_control_register = 0x44;
        constexpr uint8_t power_ports_on = 0x80;
        constexpr uint16_t storage_id = 0x2922;
        constexpr uint8_t storage_power_management = 0x70;
        constexpr uint8_t storage_messages = 0x80;

        // The controller's registers are behind its sixth base address register: 2 KiB of the memory the bus hands
        // its devices, which lies behind the machine's own memory and ends below the APICs.
        constexpr uint32_t storage_registers = 0xFEBF0000;
        constexpr uint32_t storage_registers_size = 0x800;
        constexpr uint64_t memory_window_top = 0xFEBFFFFF;

        // Its interrupt is pin A, which the ACPI tables lead to this line of the I/O APIC.
        constexpr uint8_t storage_interrupt_line = 16;
    }

    // The registers of the SATA controller (Serial ATA AHCI 1.3.1): those of the controller, and from 0x100 on those
    // of each port.
    namespace ahci
    {
        constexpr size_t ports = 6;
        constexpr uint16_t slots = 32;

        constexpr uint64_t capabilities = 0x00;
        constexpr uint64_t control = 0x04;
        constexpr uint64_t interrupt_status = 0x08;
        constexpr uint64_t ports_implemented = 0x0C;
        constexpr uint64_t version = 0x10;
        constexpr uint64_t first_port = 0x100;
        constexpr uint64_t port_size = 0x80;

        // Addresses of 64 bits, queued commands, 6 Gbit/s, AHCI only, 32 commands to a port, six ports.
        constexpr uint32_t capabilities_value = 0xC1349F05;
        constexpr uint32_t version_value = 0x00010301;
        constexpr uint32_t controller_reset = 0x1;
        constexpr uint32_t interrupts_enabled = 0x2;
        constexpr uint32_t controller_enabled = 0x80000000;

        constexpr uint64_t command_list = 0x00;
        constexpr uint64_t command_list_high = 0x04;
        constexpr uint64_t received = 0x08;
        constexpr uint64_t received_high = 0x0C;

        constexpr uint64_t port_status = 0x10;
        constexpr uint64_t port_enable = 0x14;
        constexpr uint64_t port_command = 0x18;

        constexpr uint64_t task_file = 0x20;
        constexpr uint64_t signature = 0x24;

        constexpr uint64_t link_status = 0x28;
        constexpr uint64_t link_control = 0x2C;
        constexpr uint64_t link_error = 0x30;

        constexpr uint64_t active = 0x34;
        constexpr uint64_t issued = 0x38;

        // A port's command register: its two engines, started and running, and the command it works on.
        constexpr uint32_t started = 0x1;
        constexpr uint32_t spun_up = 0x2;
        constexpr uint32_t powered = 0x4;
        constexpr uint32_t clears_busy = 0x8;
        constexpr uint32_t receives = 0x10;
        constexpr uint32_t current_slot = 0x1F00;
        constexpr uint32_t current_slot_shift = 8;

        // The system keeps in mind that the drive takes packets.
        constexpr uint32_t drive_takes_packets = 0x01000000;
        constexpr uint32_t receiving = 0x4000;
        constexpr uint32_t running = 0x8000;

        // What a port tells its system: an answer of the disk in one of three forms, a change of the link, an
        // address that is no memory, a command that failed.
        constexpr uint32_t register_received = 0x1;
        constexpr uint32_t setup_received = 0x2;
        constexpr uint32_t bits_received = 0x8;
        constexpr uint32_t region_done = 0x20;
        constexpr uint32_t connect_changed = 0x40;
        constexpr uint32_t link_state_changed = 0x400000;
        constexpr uint32_t overflow = 0x1000000;
        constexpr uint32_t bus_error = 0x20000000;
        constexpr uint32_t task_file_error = 0x40000000;
        constexpr uint32_t port_enable_bits = 0xFDC000FF;

        // The link: a disk is there and talks at the third generation's speed; the field of the control register
        // that resets it; what the error register keeps of a link that came up.
        constexpr uint32_t link_up = 0x133;
        constexpr uint32_t link_off = 0x4;
        constexpr uint32_t link_detect = 0xF;
        constexpr uint32_t link_reset = 0x1;
        constexpr uint32_t link_speed = 0xF0;
        constexpr uint32_t link_speed_shift = 4;
        constexpr uint32_t link_changed = 0x00010000;
        constexpr uint32_t link_exchanged = 0x04000000;

        constexpr uint32_t no_signature = 0xFFFFFFFF;
        constexpr uint32_t reset_task_file = 0x0150;
        constexpr uint32_t no_task_file = 0x7F;

        // The frames a controller and a disk exchange, and where a port keeps the three it receives.
        constexpr uint8_t host_to_device = 0x27;
        constexpr uint8_t device_to_host = 0x34;
        constexpr uint8_t setup = 0x5F;
        constexpr uint8_t device_bits = 0xA1;
        constexpr uint8_t is_command = 0x80;
        constexpr uint64_t setup_fis = 0x20;
        constexpr uint64_t register_fis = 0x40;
        constexpr uint64_t bits_fis = 0x58;
        constexpr size_t frame_size = 64;

        // A command's header in the list, and in its table the regions of memory behind the frame.
        constexpr size_t header_size = 0x20;
        constexpr uint16_t clears_busy_once_sent = 0x400;

        // The command is one in a packet, which is in the table too.
        constexpr uint16_t has_packet = 0x20;
        constexpr uint64_t packet = 0x40;
        constexpr uint64_t bytes_moved = 0x04;
        constexpr uint64_t first_region = 0x80;
        constexpr uint32_t region_size = 0x3FFFFF;
        constexpr uint32_t region_interrupts = 0x80000000;

        // How long a drive takes for a command, in nanoseconds, and the bytes a link of the first generation carries in
        // a microsecond. Each generation is twice as fast as the one before it.
        constexpr uint64_t drive_latency = 20'000;
        constexpr uint64_t slowest_link = 150;
    }

    // The commands of a disk and what it answers (ACS-3).
    namespace ata
    {
        constexpr uint8_t nop = 0x00;
        constexpr uint8_t manage_data = 0x06;
        constexpr uint8_t reset_device = 0x08;

        constexpr uint8_t read_sectors = 0x20;
        constexpr uint8_t read_sectors_ext = 0x24;
        constexpr uint8_t read_dma_ext = 0x25;
        constexpr uint8_t read_multiple_ext = 0x29;
        constexpr uint8_t read_log_ext = 0x2F;

        constexpr uint8_t write_sectors = 0x30;
        constexpr uint8_t write_sectors_ext = 0x34;
        constexpr uint8_t write_dma_ext = 0x35;
        constexpr uint8_t write_multiple_ext = 0x39;
        constexpr uint8_t write_dma_fua_ext = 0x3D;

        constexpr uint8_t verify = 0x40;
        constexpr uint8_t verify_ext = 0x42;
        constexpr uint8_t read_log_dma_ext = 0x47;
        constexpr uint8_t read_queued = 0x60;
        constexpr uint8_t write_queued = 0x61;
        constexpr uint8_t diagnose = 0x90;
        constexpr uint8_t packet = 0xA0;
        constexpr uint8_t identify_packet = 0xA1;
        constexpr uint8_t smart = 0xB0;
        constexpr uint8_t read_multiple = 0xC4;
        constexpr uint8_t write_multiple = 0xC5;
        constexpr uint8_t set_multiple = 0xC6;
        constexpr uint8_t read_dma = 0xC8;
        constexpr uint8_t write_dma = 0xCA;
        constexpr uint8_t write_multiple_fua_ext = 0xCE;
        constexpr uint8_t standby_immediate = 0xE0;
        constexpr uint8_t idle_immediate = 0xE1;
        constexpr uint8_t standby = 0xE2;
        constexpr uint8_t idle = 0xE3;
        constexpr uint8_t read_buffer = 0xE4;
        constexpr uint8_t check_power = 0xE5;
        constexpr uint8_t sleep = 0xE6;
        constexpr uint8_t flush = 0xE7;
        constexpr uint8_t write_buffer = 0xE8;
        constexpr uint8_t flush_ext = 0xEA;
        constexpr uint8_t identify = 0xEC;
        constexpr uint8_t set_features = 0xEF;

        constexpr uint8_t failed = 0x01;
        constexpr uint8_t data_request = 0x08;
        constexpr uint8_t seek_complete = 0x10;
        constexpr uint8_t ready = 0x40;
        constexpr uint8_t busy = 0x80;
        constexpr uint8_t aborted = 0x04;
        constexpr uint8_t not_found = 0x10;
        constexpr uint8_t uncorrectable = 0x40;
        constexpr uint8_t software_reset = 0x04;

        constexpr uint32_t disk_signature = 0x00000101;
        constexpr uint32_t packet_signature = 0xEB140101;

        // The most sectors a block of READ MULTIPLE and WRITE MULTIPLE has.
        constexpr uint8_t largest_block = 16;

        // What CHECK POWER MODE answers.
        constexpr uint8_t power_standby = 0x00;
        constexpr uint8_t power_idle = 0x80;
        constexpr uint8_t power_active = 0xFF;

        // DATA SET MANAGEMENT with sectors the system no longer needs, named by lists of 512 bytes.
        constexpr uint16_t is_discard = 0x0001;
        constexpr uint16_t most_discard_blocks = 8;

        // PACKET whose data the drive moves by itself, and what its count says when it is over.
        constexpr uint16_t packet_by_dma = 0x0001;
        constexpr uint16_t packet_is_over = 0x0003;

        namespace feature
        {
            constexpr uint8_t write_cache_on = 0x02;
            constexpr uint8_t transfer_mode = 0x03;
            constexpr uint8_t look_ahead_off = 0x55;
            constexpr uint8_t outlive_reset = 0x66;
            constexpr uint8_t write_cache_off = 0x82;
            constexpr uint8_t look_ahead_on = 0xAA;
            constexpr uint8_t end_with_reset = 0xCC;
        }

        namespace log
        {
            constexpr uint8_t directory = 0x00;
            constexpr uint8_t queue_error = 0x10;
            constexpr uint8_t identity = 0x30;
            constexpr uint16_t identity_pages = 3;
        }

        // SMART: its subcommands, and what it keeps count of (the numbers the makers of disks have in common).
        namespace health
        {
            constexpr uint8_t values = 0xD0;
            constexpr uint8_t thresholds = 0xD1;
            constexpr uint8_t keep_values = 0xD2;
            constexpr uint8_t turn_on = 0xD8;
            constexpr uint8_t turn_off = 0xD9;
            constexpr uint8_t status = 0xDA;

            // In the address of each of them.
            constexpr uint16_t signature = 0xC24F;

            constexpr uint16_t version = 0x0010;
            constexpr size_t first_value = 2;
            constexpr size_t value_size = 12;
            constexpr uint8_t hours_on = 9;
            constexpr uint8_t times_on = 12;
            constexpr uint8_t temperature = 194;
            constexpr uint8_t sectors_written = 241;
            constexpr uint8_t sectors_read = 242;
            constexpr std::array numbers{hours_on, times_on, temperature, sectors_written, sectors_read};
        }
    }

    // The commands a drive for CDs and DVDs is given in packets of twelve bytes (Multi-Media Commands - 6, SCSI Primary
    // Commands - 3). Numbers of more than one byte have the highest one first.
    namespace mmc
    {
        constexpr size_t block_size = 2048;
        constexpr size_t packet_size = 12;

        constexpr uint8_t test_unit_ready = 0x00;
        constexpr uint8_t request_sense = 0x03;
        constexpr uint8_t inquiry = 0x12;
        constexpr uint8_t start_stop_unit = 0x1B;
        constexpr uint8_t prevent_removal = 0x1E;
        constexpr uint8_t read_capacity = 0x25;
        constexpr uint8_t read_10 = 0x28;
        constexpr uint8_t seek = 0x2B;
        constexpr uint8_t read_toc = 0x43;
        constexpr uint8_t get_configuration = 0x46;
        constexpr uint8_t get_event_status = 0x4A;
        constexpr uint8_t read_disc_information = 0x51;
        constexpr uint8_t mode_sense = 0x5A;
        constexpr uint8_t read_12 = 0xA8;
        constexpr uint8_t read_dvd_structure = 0xAD;
        constexpr uint8_t set_cd_speed = 0xBB;
        constexpr uint8_t mechanism_status = 0xBD;

        constexpr uint8_t kind_of_drive = 0x05;
        constexpr uint8_t is_removable = 0x80;
        constexpr uint8_t lead_out = 0xAA;
        constexpr uint8_t data_track = 0x14;
        constexpr uint16_t profile_dvd_rom = 0x0010;

        // What was wrong: the key, and what it is about in two bytes.
        namespace sense
        {
            constexpr uint8_t not_ready = 0x02;
            constexpr uint8_t medium_error = 0x03;
            constexpr uint8_t illegal_request = 0x05;
            constexpr uint8_t unit_attention = 0x06;

            constexpr uint16_t unrecovered_read = 0x1100;
            constexpr uint16_t unknown_command = 0x2000;
            constexpr uint16_t behind_the_end = 0x2100;
            constexpr uint16_t invalid_field = 0x2400;
            constexpr uint16_t medium_has_changed = 0x2800;
            constexpr uint16_t nothing_saved = 0x3900;
            constexpr uint16_t no_medium = 0x3A00;
            constexpr uint16_t removal_prevented = 0x5302;
        }

        namespace feature
        {
            constexpr uint16_t profiles = 0x0000;
            constexpr uint16_t core = 0x0001;
            constexpr uint16_t morphing = 0x0002;
            constexpr uint16_t removable_medium = 0x0003;
            constexpr uint16_t random_readable = 0x0010;
            constexpr uint16_t dvd_read = 0x001F;
            constexpr uint16_t power_management = 0x0100;
            constexpr uint16_t timeouts = 0x0105;
        }

        namespace mode_page
        {
            constexpr uint8_t error_recovery = 0x01;
            constexpr uint8_t power = 0x1A;
            constexpr uint8_t timeouts = 0x1D;
            constexpr uint8_t capabilities = 0x2A;
            constexpr uint8_t all = 0x3F;
        }

        // The events of the medium, the one kind the drive tells of.
        namespace event
        {
            constexpr uint8_t of_medium = 4;
            constexpr uint8_t none = 0;
            constexpr uint8_t new_medium = 2;
            constexpr uint8_t medium_removed = 3;
        }
    }

    // The width of a physical address of the processor, as CPUID has it.
    constexpr uint64_t physical_address_bits = 40;

    namespace msr
    {
        constexpr uint32_t timestamp_counter = 0x10;
        constexpr uint32_t apic_base = 0x1B;
        constexpr uint32_t feature_control = 0x3A;
        constexpr uint64_t feature_control_locked = 1;
        constexpr uint64_t vmx_allowed = 4;
        constexpr uint32_t misc_enable = 0x1A0;
        constexpr uint64_t fast_strings = 1;
        constexpr uint64_t no_branch_trace_store = uint64_t{1} << 11;
        constexpr uint64_t no_event_sampling = uint64_t{1} << 12;
        constexpr uint64_t monitor_and_wait = uint64_t{1} << 18;

        // The memory type range registers: the first variable range, the fixed ranges of the first 512 KiB and of
        // the 128 KiB behind them, and the register that turns them on and has the type of everything else.
        constexpr uint32_t variable_range_base = 0x200;
        constexpr uint32_t variable_range_mask = 0x201;
        constexpr uint32_t fixed_ranges_64k = 0x250;
        constexpr uint32_t fixed_ranges_16k = 0x258;
        constexpr uint32_t default_memory_type = 0x2FF;
        constexpr uint64_t uncacheable = 0;
        constexpr uint64_t write_back = 6;
        constexpr uint64_t every_range_write_back = 0x0606060606060606;
        constexpr uint64_t range_valid = 0x800;
        constexpr uint64_t fixed_ranges_enabled = 0x400;
        constexpr uint64_t ranges_enabled = 0x800;
        constexpr uint32_t timestamp_deadline = 0x6E0;
        constexpr uint64_t apic_boot_processor = 0x100;
        constexpr uint64_t apic_enabled = 0x800;
    }

    namespace boot_services
    {
        constexpr uint64_t signature = 0x56524553544f4f42ULL;
        constexpr uint64_t first_service = 0x18;
        constexpr uint64_t size = 0x178;

        // The services in the order of the table, which is the order of their slots from first_service on.
        constexpr std::array<std::string_view, 44> names{
            "RaiseTPL",
            "RestoreTPL",
            "AllocatePages",
            "FreePages",
            "GetMemoryMap",
            "AllocatePool",
            "FreePool",
            "CreateEvent",
            "SetTimer",
            "WaitForEvent",
            "SignalEvent",
            "CloseEvent",
            "CheckEvent",
            "InstallProtocolInterface",
            "ReinstallProtocolInterface",
            "UninstallProtocolInterface",
            "HandleProtocol",
            "Reserved",
            "RegisterProtocolNotify",
            "LocateHandle",
            "LocateDevicePath",
            "InstallConfigurationTable",
            "LoadImage",
            "StartImage",
            "Exit",
            "UnloadImage",
            "ExitBootServices",
            "GetNextMonotonicCount",
            "Stall",
            "SetWatchdogTimer",
            "ConnectController",
            "DisconnectController",
            "OpenProtocol",
            "CloseProtocol",
            "OpenProtocolInformation",
            "ProtocolsPerHandle",
            "LocateHandleBuffer",
            "LocateProtocol",
            "InstallMultipleProtocolInterfaces",
            "UninstallMultipleProtocolInterfaces",
            "CalculateCrc32",
            "CopyMem",
            "SetMem",
            "CreateEventEx",
        };

        static_assert(first_service + names.size() * 8 == size);
    }

    namespace runtime_services
    {
        constexpr uint64_t signature = 0x56524553544e5552ULL;
        constexpr uint64_t first_service = 0x18;
        constexpr uint64_t size = 0x88;

        constexpr std::array<std::string_view, 14> names{
            "GetTime",
            "SetTime",
            "GetWakeupTime",
            "SetWakeupTime",
            "SetVirtualAddressMap",
            "ConvertPointer",
            "GetVariable",
            "GetNextVariableName",
            "SetVariable",
            "GetNextHighMonotonicCount",
            "ResetSystem",
            "UpdateCapsule",
            "QueryCapsuleCapabilities",
            "QueryVariableInfo",
        };

        static_assert(first_service + names.size() * 8 == size);
    }

    // EFI_LOADED_IMAGE_PROTOCOL
    namespace loaded_image
    {
        constexpr uint32_t revision_value = 0x1000;
        constexpr uint64_t revision = 0x00;
        constexpr uint64_t parent_handle = 0x08;
        constexpr uint64_t system_table = 0x10;
        constexpr uint64_t device_handle = 0x18;
        constexpr uint64_t file_path = 0x20;
        constexpr uint64_t load_options_size = 0x30;
        constexpr uint64_t load_options = 0x38;

        constexpr uint64_t image_base = 0x40;
        constexpr uint64_t image_size = 0x48;
        constexpr uint64_t image_code_type = 0x50;
        constexpr uint64_t image_data_type = 0x54;

        constexpr uint64_t unload = 0x58;
        constexpr uint64_t size = 0x60;
    }

    // EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL and its SIMPLE_TEXT_OUTPUT_MODE
    namespace text_output
    {
        constexpr std::array<std::string_view, 9> names{
            "Reset",
            "OutputString",
            "TestString",
            "QueryMode",
            "SetMode",
            "SetAttribute",
            "ClearScreen",
            "SetCursorPosition",
            "EnableCursor",
        };

        constexpr uint64_t mode = 0x48;
        constexpr uint64_t size = 0x50;

        constexpr uint64_t mode_max_mode = 0x00;
        constexpr uint64_t mode_mode = 0x04;
        constexpr uint64_t mode_attribute = 0x08;
        constexpr uint64_t mode_cursor_column = 0x0C;
        constexpr uint64_t mode_cursor_row = 0x10;
        constexpr uint64_t mode_cursor_visible = 0x14;
        constexpr uint64_t mode_size = 0x18;
    }

    // EFI_GRAPHICS_OUTPUT_PROTOCOL, its EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE and the EFI_GRAPHICS_OUTPUT_MODE_INFORMATION
    // of a mode
    namespace graphics
    {
        constexpr std::array<std::string_view, 3> names{"QueryMode", "SetMode", "Blt"};
        constexpr uint64_t mode = 0x18;
        constexpr uint64_t size = 0x20;

        constexpr uint64_t mode_max_mode = 0x00;
        constexpr uint64_t mode_mode = 0x04;
        constexpr uint64_t mode_info = 0x08;
        constexpr uint64_t mode_size_of_info = 0x10;
        constexpr uint64_t mode_frame_buffer = 0x18;
        constexpr uint64_t mode_frame_buffer_size = 0x20;
        constexpr uint64_t mode_size = 0x28;

        constexpr uint64_t info_version = 0x00;
        constexpr uint64_t info_width = 0x04;
        constexpr uint64_t info_height = 0x08;
        constexpr uint64_t info_pixel_format = 0x0C;
        constexpr uint64_t info_pixel_masks = 0x10;
        constexpr uint64_t info_pixels_per_line = 0x20;
        constexpr uint64_t info_size = 0x24;

        // PixelBlueGreenRedReserved8BitPerColor: a pixel is four bytes, blue first.
        constexpr uint32_t blue_green_red = 1;
        constexpr uint64_t bytes_per_pixel = 4;

        // EFI_GRAPHICS_OUTPUT_BLT_OPERATION
        constexpr uint64_t fill = 0;
        constexpr uint64_t video_to_buffer = 1;
        constexpr uint64_t buffer_to_video = 2;
        constexpr uint64_t video_to_video = 3;

        // The memory the display has for its picture, whatever the mode, and where the firmware puts its adapter's
        // registers.
        constexpr uint64_t frame_buffer_size = 0x1000000;
        constexpr uint32_t adapter_registers = 0xFEBE0000;
    }

    // EFI_SIMPLE_TEXT_INPUT_PROTOCOL
    namespace text_input
    {
        constexpr std::array<std::string_view, 2> names{"Reset", "ReadKeyStroke"};
        constexpr uint64_t wait_for_key = 0x10;
        constexpr uint64_t size = 0x18;
    }

    // EFI_SERIAL_IO_PROTOCOL, its mode and its control bits (UEFI 2.10, 12.8)
    namespace serial_io
    {
        constexpr uint32_t revision_value = 0x00010001;
        constexpr uint64_t first_service = 0x08;

        constexpr std::array<std::string_view, 6>
            names{"Reset", "SetAttributes", "SetControl", "GetControl", "Write", "Read"};

        constexpr uint64_t mode = 0x38;
        constexpr uint64_t device_type = 0x40;
        constexpr uint64_t size = 0x48;

        constexpr uint32_t terminal_ready = 0x0001;
        constexpr uint32_t request_to_send = 0x0002;
        constexpr uint32_t clear_to_send = 0x0010;
        constexpr uint32_t data_set_ready = 0x0020;
        constexpr uint32_t ring = 0x0040;
        constexpr uint32_t carrier = 0x0080;
        constexpr uint32_t input_empty = 0x0100;
        constexpr uint32_t output_empty = 0x0200;
        constexpr uint32_t hardware_loopback = 0x1000;
        constexpr uint32_t software_loopback = 0x2000;
        constexpr uint32_t flow_control = 0x4000;

        constexpr uint32_t settable = terminal_ready | request_to_send | hardware_loopback | software_loopback
            | flow_control;

        constexpr uint32_t all_controls = settable | clear_to_send | data_set_ready | ring | carrier | input_empty
            | output_empty;

        constexpr uint32_t no_parity = 1;
        constexpr uint32_t even_parity = 2;
        constexpr uint32_t odd_parity = 3;
        constexpr uint32_t mark_parity = 4;
        constexpr uint32_t space_parity = 5;
        constexpr uint32_t one_stop_bit = 1;
        constexpr uint32_t one_and_a_half_stop_bits = 2;
        constexpr uint32_t two_stop_bits = 3;

        // As every serial device is when its driver starts it: a wait of a second for each character.
        struct mode_data
        {
            uint32_t control_mask{all_controls};
            uint32_t timeout{1'000'000};
            uint64_t baud_rate{115'200};
            uint32_t receive_fifo_depth{1};
            uint32_t data_bits{8};
            uint32_t parity{no_parity};
            uint32_t stop_bits{one_stop_bit};
        };

        static_assert(sizeof(mode_data) == 0x20);

        // The last node of the port's device path has the attributes too.
        constexpr uint64_t node_size = 19;
        constexpr uint64_t node_baud_rate = 8;
        constexpr uint64_t node_data_bits = 16;
        constexpr uint64_t node_parity = 17;
        constexpr uint64_t node_stop_bits = 18;
    }

    // EFI_SIMPLE_POINTER_PROTOCOL, its state and its mode
    namespace simple_pointer
    {
        constexpr std::array<std::string_view, 2> names{"Reset", "GetState"};
        constexpr uint64_t wait_for_input = 0x10;
        constexpr uint64_t mode = 0x18;
        constexpr uint64_t size = 0x20;

        struct pointer_state
        {
            int32_t right{};
            int32_t down{};
            int32_t turned{};
            uint8_t left_button{};
            uint8_t right_button{};
            std::array<uint8_t, 2> padding{};
        };

        // The counts the device tells for a millimeter, or none in a direction it does not know.
        struct pointer_mode
        {
            std::array<uint64_t, 3> resolution{};
            uint8_t left_button{};
            uint8_t right_button{};
            std::array<uint8_t, 6> padding{};
        };
    }

    // EFI_SIMPLE_NETWORK_PROTOCOL, its mode and what it counts
    namespace simple_network
    {
        constexpr uint64_t revision_value = 0x00010000;
        constexpr uint64_t first_service = 0x08;

        constexpr std::array<std::string_view, 13> names{
            "Start",
            "Stop",
            "Initialize",
            "Reset",
            "Shutdown",
            "ReceiveFilters",
            "StationAddress",
            "Statistics",
            "MCastIpToMac",
            "NvData",
            "GetStatus",
            "Transmit",
            "Receive",
        };

        constexpr uint64_t wait_for_packet = 0x70;
        constexpr uint64_t mode = 0x78;
        constexpr uint64_t size = 0x80;

        constexpr uint32_t stopped = 0;
        constexpr uint32_t started = 1;
        constexpr uint32_t initialized = 2;

        constexpr uint32_t receive_unicast = 0x01;
        constexpr uint32_t receive_multicast = 0x02;
        constexpr uint32_t receive_broadcast = 0x04;
        constexpr uint32_t receive_promiscuous = 0x08;
        constexpr uint32_t receive_promiscuous_multicast = 0x10;
        constexpr uint32_t all_filters = 0x1F;

        constexpr uint32_t receive_interrupt = 0x1;
        constexpr uint32_t transmit_interrupt = 0x2;

        // RFC 3232's number for Ethernet.
        constexpr uint8_t ethernet_interface = 1;

        constexpr uint32_t most_groups = 16;

        using hardware_address = std::array<uint8_t, 32>;

        struct mode_data
        {
            uint32_t state{};
            uint32_t hardware_address_size{};
            uint32_t media_header_size{};
            uint32_t max_packet_size{};
            uint32_t settings_size{};
            uint32_t settings_access_size{};
            uint32_t receive_filter_mask{};
            uint32_t receive_filter_setting{};
            uint32_t max_multicast_count{};
            uint32_t multicast_count{};
            std::array<hardware_address, most_groups> multicast{};
            hardware_address current{};
            hardware_address broadcast{};
            hardware_address permanent{};
            uint8_t interface_type{};
            uint8_t address_changeable{};
            uint8_t multiple_transmits{};
            uint8_t media_present_supported{};
            uint8_t media_present{};
            std::array<uint8_t, 3> padding{};
        };

        static_assert(sizeof(mode_data) == 0x290);

        // The counters of EFI_NETWORK_STATISTICS by their place there.
        enum statistic : size_t
        {
            received_total = 0,
            received_good = 1,
            received_undersize = 2,
            received_oversize = 3,
            received_dropped = 4,
            received_unicast = 5,
            received_broadcast = 6,
            received_multicast = 7,
            received_wrong_sum = 8,
            received_bytes = 9,
            sent_total = 10,
            sent_good = 11,
            sent_undersize = 12,
            sent_oversize = 13,
            sent_dropped = 14,
            sent_unicast = 15,
            sent_broadcast = 16,
            sent_multicast = 17,
            sent_wrong_sum = 18,
            sent_bytes = 19,
            collisions = 20,
            unsupported_protocol = 21,
            received_twice = 22,
            received_undecipherable = 23,
            sent_with_error = 24,
            sent_again = 25,
        };

        using statistics = std::array<uint64_t, 26>;

        constexpr std::array unknown_statistics{
            received_undersize,
            received_wrong_sum,
            sent_undersize,
            sent_oversize,
            sent_dropped,
            sent_wrong_sum,
            collisions,
            unsupported_protocol,
            received_twice,
            received_undecipherable,
            sent_with_error,
            sent_again,
        };
    }

    // EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL and the EFI_KEY_DATA it hands out
    namespace text_input_ex
    {
        constexpr std::array<std::string_view, 2> first_names{"Reset", "ReadKeyStrokeEx"};
        constexpr uint64_t wait_for_key = 0x10;
        constexpr uint64_t second_services = 0x18;
        constexpr std::array<std::string_view, 3> second_names{"SetState", "RegisterKeyNotify", "UnregisterKeyNotify"};
        constexpr uint64_t size = 0x30;

        constexpr uint32_t right_shift = 0x001;
        constexpr uint32_t left_shift = 0x002;
        constexpr uint32_t right_control = 0x004;
        constexpr uint32_t left_control = 0x008;
        constexpr uint32_t right_alt = 0x010;
        constexpr uint32_t left_alt = 0x020;
        constexpr uint32_t right_logo = 0x040;
        constexpr uint32_t left_logo = 0x080;
        constexpr uint32_t menu = 0x100;
        constexpr uint32_t shift_state_valid = 0x80000000;

        constexpr uint8_t scroll_lock = 0x01;
        constexpr uint8_t num_lock = 0x02;
        constexpr uint8_t caps_lock = 0x04;
        constexpr uint8_t locks = scroll_lock | num_lock | caps_lock;
        constexpr uint8_t state_exposed = 0x40;
        constexpr uint8_t toggle_state_valid = 0x80;

        struct key_data
        {
            uint16_t scan{};
            char16_t character{};
            uint32_t shift_state{};
            uint8_t toggle_state{};
            std::array<uint8_t, 3> padding{};

            // A key that is only shift, Ctrl and the like.
            constexpr bool is_partial() const
            {
                return this->scan == 0 && this->character == 0;
            }

            friend bool operator==(const key_data&, const key_data&) = default;
        };

        static_assert(sizeof(key_data) == 12);
    }

    // EFI_SIMPLE_FILE_SYSTEM_PROTOCOL
    namespace file_system
    {
        constexpr uint64_t revision_value = 0x00010000;
        constexpr uint64_t open_volume = 0x08;
        constexpr uint64_t size = 0x10;
    }

    // EFI_FILE_PROTOCOL, EFI_FILE_INFO and EFI_FILE_SYSTEM_INFO
    namespace file
    {
        constexpr uint64_t revision_value = 0x00020000;
        constexpr uint64_t first_service = 0x08;

        constexpr std::array<std::string_view, 14> names{
            "Open",
            "Close",
            "Delete",
            "Read",
            "Write",
            "GetPosition",
            "SetPosition",
            "GetInfo",
            "SetInfo",
            "Flush",
            "OpenEx",
            "ReadEx",
            "WriteEx",
            "FlushEx",
        };

        // Where the size and the address of the buffer are in EFI_FILE_IO_TOKEN.
        constexpr uint64_t token_size = 0x10;
        constexpr uint64_t token_buffer = 0x18;
        constexpr uint64_t size = first_service + names.size() * 8;

        constexpr uint64_t mode_read = 0x1;
        constexpr uint64_t mode_write = 0x2;
        constexpr uint64_t mode_create = 0x8000000000000000ULL;

        constexpr uint64_t attribute_read_only = 0x01;
        constexpr uint64_t attribute_directory = 0x10;
        constexpr uint64_t attribute_archive = 0x20;
        constexpr uint64_t valid_attributes = 0x37;

        constexpr uint64_t info_size = 0x00;
        constexpr uint64_t info_file_size = 0x08;
        constexpr uint64_t info_physical_size = 0x10;
        constexpr uint64_t info_create_time = 0x18;
        constexpr uint64_t info_last_access_time = 0x28;
        constexpr uint64_t info_modification_time = 0x38;
        constexpr uint64_t info_attribute = 0x48;
        constexpr uint64_t info_file_name = 0x50;

        constexpr uint64_t system_info_size = 0x00;
        constexpr uint64_t system_info_read_only = 0x08;
        constexpr uint64_t system_info_volume_size = 0x10;
        constexpr uint64_t system_info_free_space = 0x18;
        constexpr uint64_t system_info_block_size = 0x20;
        constexpr uint64_t system_info_volume_label = 0x24;
    }

    // EFI_BLOCK_IO_PROTOCOL and its EFI_BLOCK_IO_MEDIA
    namespace block_io
    {
        constexpr uint64_t revision_value = 0x00020001;
        constexpr uint64_t media = 0x08;
        constexpr uint64_t first_service = 0x10;
        constexpr std::array<std::string_view, 4> names{"Reset", "ReadBlocks", "WriteBlocks", "FlushBlocks"};

        constexpr uint32_t the_media_id = 1;
        constexpr uint64_t media_id = 0x00;
        constexpr uint64_t removable_media = 0x04;
        constexpr uint64_t media_present = 0x05;
        constexpr uint64_t logical_partition = 0x06;
        constexpr uint64_t read_only = 0x07;
        constexpr uint64_t block_size = 0x0C;
        constexpr uint64_t last_block = 0x18;
        constexpr uint64_t logical_blocks_per_physical_block = 0x28;
        constexpr uint64_t media_size = 0x30;
    }

    // EFI_DISK_IO_PROTOCOL
    namespace disk_io
    {
        constexpr uint64_t revision_value = 0x00010000;
        constexpr uint64_t first_service = 0x08;
        constexpr std::array<std::string_view, 2> names{"ReadDisk", "WriteDisk"};
    }

    // EFI_BLOCK_IO2_PROTOCOL, whose media are in front
    namespace block_io2
    {
        constexpr uint64_t first_service = 0x08;
        constexpr std::array<std::string_view, 4> names{"Reset", "ReadBlocksEx", "WriteBlocksEx", "FlushBlocksEx"};
    }

    // EFI_DISK_IO2_PROTOCOL
    namespace disk_io2
    {
        constexpr uint64_t revision_value = 0x00020000;
        constexpr uint64_t first_service = 0x08;
        constexpr std::array<std::string_view, 4> names{"Cancel", "ReadDiskEx", "WriteDiskEx", "FlushDiskEx"};
    }

    // EFI_HII_DATABASE_PROTOCOL and EFI_HII_STRING_PROTOCOL, the types of packages and what is told of them
    namespace hii
    {
        constexpr std::array<std::string_view, 11> database_names{
            "NewPackageList",
            "RemovePackageList",
            "UpdatePackageList",
            "ListPackageLists",
            "ExportPackageLists",
            "RegisterPackageNotify",
            "UnregisterPackageNotify",
            "FindKeyboardLayouts",
            "GetKeyboardLayout",
            "SetKeyboardLayout",
            "GetPackageListHandle",
        };

        constexpr std::array<std::string_view, 5>
            string_names{"NewString", "GetString", "SetString", "GetLanguages", "GetSecondaryLanguages"};

        constexpr uint8_t all = 0x00;
        constexpr uint8_t of_guid = 0x01;
        constexpr uint8_t strings = 0x04;
        constexpr uint8_t device_path = 0x08;
        constexpr uint8_t keyboard_layouts = 0x09;
        constexpr uint8_t end = 0xDF;

        constexpr uint64_t made = 0x1;
        constexpr uint64_t removed = 0x2;
        constexpr uint64_t exported = 0x4;
        constexpr uint64_t added = 0x8;
    }

    // EFI_PCI_IO_PROTOCOL, behind whose services are the size and the address of the device's ROM, which none has
    namespace pci_io
    {
        constexpr std::array<std::string_view, 18> names{
            "PollMem",
            "PollIo",
            "Mem.Read",
            "Mem.Write",
            "Io.Read",
            "Io.Write",
            "Pci.Read",
            "Pci.Write",
            "CopyMem",
            "Map",
            "Unmap",
            "AllocateBuffer",
            "FreeBuffer",
            "Flush",
            "GetLocation",
            "Attributes",
            "GetBarAttributes",
            "SetBarAttributes",
        };

        constexpr uint64_t size = names.size() * 8 + 0x10;

        constexpr uint64_t write_combined = 0x80;
        constexpr uint64_t cached = 0x800;
        constexpr uint64_t dual_address = 0x8000;
    }

    // EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL, between the handle it is a child of, which it is of none, and its segment's
    // number
    namespace pci_root_bridge_io
    {
        constexpr uint64_t first_service = 0x08;

        constexpr std::array<std::string_view, 17> names{
            "PollMem",
            "PollIo",
            "Mem.Read",
            "Mem.Write",
            "Io.Read",
            "Io.Write",
            "Pci.Read",
            "Pci.Write",
            "CopyMem",
            "Map",
            "Unmap",
            "AllocateBuffer",
            "FreeBuffer",
            "Flush",
            "GetAttributes",
            "SetAttributes",
            "Configuration",
        };

        constexpr uint64_t size = first_service + names.size() * 8 + 0x08;
    }

    // EFI_PARTITION_INFO_PROTOCOL
    namespace partition_info
    {
        constexpr uint64_t revision = 0x00;
        constexpr uint32_t revision_value = 0x00001000;

        constexpr uint64_t type = 0x04;
        constexpr uint32_t type_other = 0;
        constexpr uint32_t type_mbr = 1;
        constexpr uint32_t type_gpt = 2;

        constexpr uint64_t system = 0x08;
        constexpr uint64_t entry = 0x10;
        constexpr uint64_t entry_size = 128;
        constexpr uint64_t size = entry + entry_size;
    }

    // EFI_TIME
    struct time
    {
        uint16_t year{};
        uint8_t month{};
        uint8_t day{};
        uint8_t hour{};
        uint8_t minute{};
        uint8_t second{};
        uint8_t pad1{};
        uint32_t nanosecond{};
        int16_t time_zone{};
        uint8_t daylight{};
        uint8_t pad2{};
    };

    static_assert(sizeof(time) == 16);

    constexpr int16_t unspecified_time_zone = 2047;

    // EFI_RT_PROPERTIES_TABLE, and the bits of the runtime services in it
    struct runtime_properties
    {
        uint16_t version{1};
        uint16_t length{8};
        uint32_t supported{};
    };

    constexpr std::array<std::pair<std::string_view, uint32_t>, 14> runtime_service_bits{
        {
            {"GetTime", 0x0001},
            {"SetTime", 0x0002},
            {"GetWakeupTime", 0x0004},
            {"SetWakeupTime", 0x0008},
            {"GetVariable", 0x0010},
            {"GetNextVariableName", 0x0020},
            {"SetVariable", 0x0040},
            {"SetVirtualAddressMap", 0x0080},
            {"ConvertPointer", 0x0100},
            {"GetNextHighMonotonicCount", 0x0200},
            {"ResetSystem", 0x0400},
            {"UpdateCapsule", 0x0800},
            {"QueryCapsuleCapabilities", 0x1000},
            {"QueryVariableInfo", 0x2000},
        },
    };

    // Device path nodes
    namespace device_path
    {
        constexpr uint8_t type_hardware = 0x01;
        constexpr uint8_t type_acpi = 0x02;
        constexpr uint8_t type_messaging = 0x03;
        constexpr uint8_t type_media = 0x04;
        constexpr uint8_t type_end = 0x7F;

        constexpr uint8_t subtype_pci = 0x01;
        constexpr uint8_t subtype_acpi = 0x01;
        constexpr uint8_t subtype_mac_address = 0x0B;
        constexpr uint8_t subtype_ipv4 = 0x0C;
        constexpr uint8_t subtype_uri = 0x18;
        constexpr uint8_t subtype_dns = 0x1F;
        constexpr uint8_t subtype_sata = 0x12;
        constexpr uint8_t subtype_hard_drive = 0x01;
        constexpr uint8_t subtype_cd_rom = 0x02;
        constexpr uint8_t subtype_file_path = 0x04;
        constexpr uint8_t subtype_end_instance = 0x01;
        constexpr uint8_t subtype_end_entire = 0xFF;
    }

    // Events
    constexpr uint32_t evt_timer = 0x80000000;
    constexpr uint32_t evt_runtime = 0x40000000;
    constexpr uint32_t evt_notify_wait = 0x00000100;
    constexpr uint32_t evt_notify_signal = 0x00000200;
    constexpr uint32_t evt_signal_exit_boot_services = 0x00000201;
    constexpr uint32_t evt_signal_virtual_address_change = 0x60000202;

    constexpr uint32_t timer_cancel = 0;
    constexpr uint32_t timer_periodic = 1;
    constexpr uint32_t timer_relative = 2;

    constexpr uint64_t tpl_application = 4;
    constexpr uint64_t tpl_callback = 8;
    constexpr uint64_t tpl_notify = 16;
    constexpr uint64_t tpl_high_level = 31;

    // The control word of the x87 and of the vector unit an image starts with (UEFI 2.10, 2.3.4): every exception
    // masked.
    constexpr uint16_t initial_float_control = 0x037F;
    constexpr uint32_t initial_vector_control = 0x1F80;

    // OpenProtocol
    namespace open_protocol
    {
        constexpr uint32_t by_handle_protocol = 0x01;
        constexpr uint32_t get = 0x02;
        constexpr uint32_t test = 0x04;
        constexpr uint32_t by_child_controller = 0x08;
        constexpr uint32_t by_driver = 0x10;
        constexpr uint32_t exclusive = 0x20;
    }

    // LocateHandle
    constexpr uint32_t locate_all_handles = 0;
    constexpr uint32_t locate_by_register_notify = 1;
    constexpr uint32_t locate_by_protocol = 2;

    // Variables
    constexpr uint32_t variable_non_volatile = 0x1;
    constexpr uint32_t variable_bootservice_access = 0x2;
    constexpr uint32_t variable_runtime_access = 0x4;
    constexpr uint32_t variable_hardware_error_record = 0x8;

    // Deprecated: a variable that asks for it is not supported (UEFI 2.10, 8.2.3).
    constexpr uint32_t variable_counter_authentication = 0x10;
    constexpr uint32_t variable_time_based_authenticated_write_access = 0x20;
    constexpr uint32_t variable_append_write = 0x40;
    constexpr uint32_t variable_enhanced_authenticated_access = 0x80;

    namespace guids
    {
        constexpr guid loaded_image{0x5B1B31A1, 0x9562, 0x11D2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};

        constexpr guid
            loaded_image_device_path{0xBC62157E, 0x3E33, 0x4FEC, {0x99, 0x20, 0x2D, 0x3B, 0x36, 0xD7, 0x50, 0xDF}};

        constexpr guid device_path{0x09576E91, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
        constexpr guid simple_text_input{0x387477C1, 0x69C7, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};

        constexpr guid
            simple_text_input_ex{0xDD9E7534, 0x7762, 0x4698, {0x8C, 0x14, 0xF5, 0x85, 0x17, 0xA6, 0x25, 0xAA}};

        constexpr guid serial_io{0xBB25CF6F, 0xF1D4, 0x11D2, {0x9A, 0x0C, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0xFD}};

        // What is at the other end of a serial port: a terminal.
        constexpr guid serial_terminal{0x6AD9A60F, 0x5815, 0x4C7C, {0x8A, 0x10, 0x50, 0x53, 0xD2, 0xBF, 0x7A, 0x1B}};
        constexpr guid simple_text_output{0x387477C2, 0x69C7, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
        constexpr guid simple_file_system{0x964E5B22, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
        constexpr guid file_info{0x09576E92, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
        constexpr guid driver_binding{0x18A031AB, 0xB443, 0x4D1A, {0xA5, 0xC0, 0x0C, 0x09, 0x26, 0x1E, 0x9F, 0x71}};

        constexpr guid
            driver_family_override{0xB1EE129E, 0xDA36, 0x4181, {0x91, 0xF8, 0x04, 0xA4, 0x92, 0x37, 0x66, 0xA7}};

        constexpr guid
            platform_driver_override{0x6B30C738, 0xA391, 0x11D4, {0x9A, 0x3B, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};

        constexpr guid
            bus_specific_driver_override{0x3BC1B285, 0x8A15, 0x4A82, {0xAA, 0xBF, 0x4D, 0x7D, 0x13, 0xFB, 0x32, 0x65}};

        constexpr guid load_file{0x56EC3091, 0x954C, 0x11D2, {0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
        constexpr guid load_file2{0x4006C0C1, 0xFCB3, 0x403E, {0x99, 0x6D, 0x4A, 0x6C, 0x87, 0x24, 0xE0, 0x6D}};

        constexpr guid
            file_system_volume_label{0xDB47D7D3, 0xFE81, 0x11D3, {0x9A, 0x35, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};

        constexpr guid file_system_info{0x09576E93, 0x6D3F, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
        constexpr guid block_io{0x964E5B21, 0x6459, 0x11D2, {0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};
        constexpr guid disk_io{0xCE345171, 0xBA0B, 0x11D2, {0x8E, 0x4F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};

        constexpr guid
            system_partition_type{0xC12A7328, 0xF81F, 0x11D2, {0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B}};

        constexpr guid pxe_base_code{0x03C4E603, 0xAC28, 0x11D3, {0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};

        constexpr guid
            pxe_base_code_callback{0x245DCA21, 0xFB7B, 0x11D3, {0x8F, 0x01, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B}};

        constexpr guid
            managed_network_binding{0xF36FF770, 0xA7E1, 0x42CF, {0x9E, 0xD2, 0x56, 0xF0, 0xF2, 0x71, 0xF4, 0x4C}};

        constexpr guid managed_network{0x7AB33A91, 0xACE5, 0x4326, {0xB5, 0x72, 0xE7, 0xEE, 0x33, 0xD3, 0x9F, 0x16}};
        constexpr guid udp4_binding{0x83F01464, 0x99BD, 0x45E5, {0xB3, 0x83, 0xAF, 0x63, 0x05, 0xD8, 0xE9, 0xE6}};
        constexpr guid udp4{0x3AD9DF29, 0x4501, 0x478D, {0xB1, 0xF8, 0x7F, 0x7F, 0xE7, 0x0E, 0x50, 0xF3}};
        constexpr guid tcp4_binding{0x00720665, 0x67EB, 0x4A99, {0xBA, 0xF7, 0xD3, 0xC3, 0x3A, 0x1C, 0x7C, 0xC9}};
        constexpr guid tcp4{0x65530BC7, 0xA359, 0x410F, {0xB0, 0x10, 0x5A, 0xAD, 0xC7, 0xEC, 0x2B, 0x62}};
        constexpr guid dns4_binding{0xB625B186, 0xE063, 0x44F7, {0x89, 0x05, 0x6A, 0x74, 0xDC, 0x6F, 0x52, 0xB4}};
        constexpr guid dns4{0xAE3D28CC, 0xE05B, 0x4FA1, {0xA0, 0x11, 0x7E, 0xB5, 0x5A, 0x3F, 0x14, 0x01}};
        constexpr guid http_binding{0xBDC8E6AF, 0xD9BC, 0x4379, {0xA7, 0x2A, 0xE0, 0xC4, 0xE7, 0x5D, 0xAE, 0x1C}};
        constexpr guid http{0x7A59B29B, 0x910B, 0x4171, {0x82, 0x42, 0xA8, 0x5A, 0x0D, 0xF2, 0x5B, 0x5B}};
        constexpr guid ip4_config2{0x5B446ED1, 0xE30B, 0x4FAA, {0x87, 0x1A, 0x36, 0x54, 0xEC, 0xA3, 0x60, 0x80}};
        constexpr guid simple_network{0xA19832B9, 0xAC25, 0x11D3, {0x9A, 0x2D, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
        constexpr guid simple_pointer{0x31878C87, 0x0B75, 0x11D5, {0x9A, 0x4F, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
        constexpr guid pci_io{0x4CF5B200, 0x68B8, 0x4CA5, {0x9E, 0xEC, 0xB2, 0x3E, 0x3F, 0x50, 0x02, 0x9A}};
        constexpr guid pci_root_bridge_io{0x2F707EBB, 0x4A1A, 0x11D4, {0x9A, 0x38, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};

        constexpr guid hii_database{0xEF9FC172, 0xA1B2, 0x4693, {0xB3, 0x27, 0x6D, 0x32, 0xFC, 0x41, 0x60, 0x42}};
        constexpr guid hii_string{0x0FD96974, 0x23AA, 0x4CDC, {0xB9, 0xCB, 0x98, 0xD1, 0x77, 0x50, 0x32, 0x2A}};
        constexpr guid hii_package_list{0x6A1EE763, 0xD47A, 0x43B4, {0xAA, 0xBE, 0xEF, 0x1D, 0xE2, 0xAB, 0x56, 0xFC}};

        constexpr guid
            keyboard_layout_event{0x14982A4F, 0xB0ED, 0x45B8, {0xA8, 0x11, 0x5A, 0x7A, 0x9B, 0xC2, 0x32, 0xDF}};

        constexpr guid block_io2{0xA77B2472, 0xE282, 0x4E9F, {0xA2, 0x45, 0xC2, 0xC0, 0xE2, 0x7B, 0xBC, 0xC1}};
        constexpr guid disk_io2{0x151C8EAE, 0x7F2C, 0x472C, {0x9E, 0x54, 0x98, 0x28, 0x19, 0x4F, 0x6A, 0x88}};
        constexpr guid partition_info{0x8CF2F62C, 0xBC9B, 0x4821, {0x80, 0x8D, 0xEC, 0x9E, 0xC4, 0x21, 0xA1, 0xA0}};
        constexpr guid disk_info{0xD432A67F, 0x14DC, 0x484B, {0xB3, 0xBB, 0x3F, 0x02, 0x91, 0x84, 0x93, 0x27}};
        constexpr guid disk_info_ahci{0x9E498932, 0x4ABC, 0x45AF, {0xA3, 0x4D, 0x02, 0x47, 0x78, 0x7B, 0xE7, 0xC6}};
        constexpr guid graphics_output{0x9042A9DE, 0x23DC, 0x4A38, {0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A}};
        constexpr guid global_variable{0x8BE4DF61, 0x93CA, 0x11D2, {0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C}};

        constexpr guid
            image_security_database{0xD719B2CB, 0x3D3A, 0x4596, {0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F}};

        constexpr guid acpi1_table{0xEB9D2D30, 0x2D88, 0x11D3, {0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
        constexpr guid acpi_table{0x8868E871, 0xE4F1, 0x11D3, {0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81}};
        constexpr guid smbios_table{0xEB9D2D31, 0x2D88, 0x11D3, {0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
        constexpr guid smbios3_table{0xF2FD1544, 0x9794, 0x4A2C, {0x99, 0x2E, 0xE5, 0xBB, 0xCF, 0x20, 0xE3, 0x94}};
        constexpr guid timestamp{0xAFBFDE41, 0x2E6E, 0x4262, {0xBA, 0x65, 0x62, 0xB9, 0x23, 0x6E, 0x54, 0x95}};
        constexpr guid reset_notification{0x9DA34AE0, 0xEAF9, 0x4BBF, {0x8E, 0xC3, 0xFD, 0x60, 0x22, 0x6C, 0x44, 0xBE}};
        constexpr guid rng{0x3152BCA5, 0xEADE, 0x433D, {0x86, 0x2E, 0xC0, 0x1C, 0xDC, 0x29, 0x1F, 0x44}};
        constexpr guid tcg2{0x607F766C, 0x7455, 0x42BE, {0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F}};

        constexpr guid
            tcg2_final_events_table{0x1E2ED096, 0x30E2, 0x4254, {0xBD, 0x89, 0x86, 0x3B, 0xBE, 0xF8, 0x23, 0x25}};

        constexpr guid tcg{0xF541796D, 0xA62E, 0x4954, {0xA7, 0x75, 0x95, 0x84, 0xF6, 0x1B, 0x9C, 0xDD}};

        constexpr guid
            device_path_to_text{0x8B843E20, 0x8132, 0x4852, {0x90, 0xCC, 0x55, 0x1A, 0x4E, 0x4A, 0x7F, 0x1C}};

        constexpr guid
            device_path_from_text{0x05C99A21, 0xC70F, 0x4AD2, {0x8A, 0x5F, 0x35, 0xDF, 0x33, 0x43, 0xF5, 0x1E}};

        constexpr guid
            device_path_utilities{0x0379BE4E, 0xD706, 0x437D, {0xB0, 0x37, 0xED, 0xB8, 0x2F, 0xB7, 0x72, 0xA4}};

        constexpr guid mp_services{0x3FDDA605, 0xA76E, 0x4F46, {0xAD, 0x29, 0x12, 0xF4, 0x53, 0x1B, 0x3D, 0x08}};
        constexpr guid rng_ctr_256{0x44F0DE6E, 0x4D8C, 0x4045, {0xA8, 0xC7, 0x4D, 0xD1, 0x68, 0x85, 0x6B, 0x9E}};
        constexpr guid rng_raw{0xE43176D7, 0xB6E8, 0x4827, {0xB7, 0x84, 0x7F, 0xFD, 0xC4, 0xB6, 0x85, 0x61}};
        constexpr guid edid_discovered{0x1C0C34F6, 0xD380, 0x41FA, {0xA0, 0x49, 0x8A, 0xD0, 0x6C, 0x1A, 0x66, 0xAA}};
        constexpr guid edid_active{0xBD8C1056, 0x9F36, 0x44EC, {0x92, 0xA8, 0xA6, 0x33, 0x7F, 0x81, 0x79, 0x86}};
        constexpr guid decompress{0xD8117CFE, 0x94A6, 0x11D4, {0x9A, 0x3A, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};

        constexpr guid
            acpi_table_protocol{0xFFE06BDD, 0x6107, 0x46A6, {0x7B, 0xB2, 0x5A, 0x9C, 0x7E, 0xC5, 0x27, 0x5C}};

        constexpr guid memory_attribute{0xF4560CF6, 0x40EC, 0x4B4A, {0xA1, 0x92, 0xBF, 0x1D, 0x57, 0xD0, 0xB1, 0x89}};
        constexpr guid unicode_collation{0x1D85CD7F, 0xF43D, 0x11D2, {0x9A, 0x0C, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D}};
        constexpr guid unicode_collation2{0xA4C751FC, 0x23AE, 0x4C3E, {0x92, 0xE9, 0x49, 0x64, 0xCF, 0x63, 0xF3, 0x49}};
        constexpr guid security_arch{0xA46423E3, 0x4617, 0x49F1, {0xB9, 0xFF, 0xD1, 0xBF, 0xA9, 0x11, 0x58, 0x39}};
        constexpr guid security2_arch{0x94AB2F58, 0x1438, 0x4EF1, {0x91, 0x52, 0x18, 0x94, 0x1A, 0x3A, 0x0E, 0x68}};
        constexpr guid pkcs7_verify{0x47889FB2, 0xD671, 0x4FAB, {0xA0, 0xCA, 0xDF, 0x0E, 0x44, 0xDF, 0x70, 0xD6}};
        constexpr guid hash2{0x55B1D734, 0xC5E1, 0x49DB, {0x96, 0x47, 0xB1, 0x6A, 0xFB, 0x0E, 0x30, 0x5B}};

        constexpr guid
            hash2_service_binding{0xDA836F8D, 0x217F, 0x4CA0, {0x99, 0xC2, 0x1C, 0xA4, 0xE1, 0x60, 0x77, 0xEA}};

        constexpr guid event_before_exit_boot_services{
            0x8BE0E274,
            0x3970,
            0x4B44,
            {0x80, 0xC5, 0x1A, 0xB9, 0x50, 0x2F, 0x3B, 0xFC},
        };

        constexpr guid
            event_exit_boot_services{0x27ABF055, 0xB1B8, 0x4C26, {0x80, 0x48, 0x74, 0x8F, 0x37, 0xBA, 0xA2, 0xDF}};

        constexpr guid
            event_virtual_address_change{0x13FA7698, 0xC831, 0x49C7, {0x87, 0xEA, 0x8F, 0x43, 0xFC, 0xC2, 0x51, 0x96}};

        constexpr guid
            event_memory_map_change{0x78BEE926, 0x692F, 0x48FD, {0x9E, 0xDB, 0x01, 0x42, 0x2E, 0xF0, 0xD7, 0xAB}};

        constexpr guid event_reset_system{0x62DA6A56, 0x13FB, 0x485A, {0xA8, 0xDA, 0xA3, 0xDD, 0x79, 0x12, 0xCB, 0x6B}};

        constexpr guid
            memory_attributes_table{0xDCFA911D, 0x26EB, 0x469F, {0xA2, 0x20, 0x38, 0xB7, 0xDC, 0x46, 0x12, 0x20}};

        constexpr guid
            debug_image_info_table{0x49152E77, 0x1ADA, 0x4764, {0xB7, 0xA2, 0x7A, 0xFE, 0xFE, 0xD9, 0x5E, 0x8B}};

        constexpr guid
            runtime_properties_table{0xEB66918A, 0x7EEF, 0x402A, {0x84, 0x2E, 0x93, 0x1D, 0x21, 0xC3, 0x8A, 0xE9}};

        constexpr guid
            event_ready_to_boot{0x7CE88FB3, 0x4BD7, 0x4679, {0x87, 0xA8, 0xA8, 0xD8, 0xDE, 0xE5, 0x0D, 0x2B}};

        constexpr guid
            event_after_ready_to_boot{0x3A2A00AD, 0x98B9, 0x4CDF, {0xA4, 0x78, 0x70, 0x27, 0x77, 0xF1, 0xC1, 0x0B}};
    }

    // The name the specification gives a protocol or table, for the log.
    constexpr std::string_view known_name(const guid& id)
    {
        constexpr std::array<std::pair<guid, std::string_view>, 71> names{
            {
                {guids::loaded_image, "LoadedImage"},
                {guids::loaded_image_device_path, "LoadedImageDevicePath"},
                {guids::device_path, "DevicePath"},
                {guids::simple_text_input, "SimpleTextInput"},
                {guids::serial_io, "SerialIo"},
                {guids::simple_text_input_ex, "SimpleTextInputEx"},
                {guids::simple_text_output, "SimpleTextOutput"},
                {guids::simple_file_system, "SimpleFileSystem"},
                {guids::file_info, "FileInfo"},
                {guids::file_system_info, "FileSystemInfo"},
                {guids::block_io, "BlockIo"},
                {guids::disk_io, "DiskIo"},
                {guids::simple_pointer, "SimplePointer"},
                {guids::pxe_base_code, "PxeBaseCode"},
                {guids::pxe_base_code_callback, "PxeBaseCodeCallback"},
                {guids::managed_network_binding, "ManagedNetworkServiceBinding"},
                {guids::managed_network, "ManagedNetwork"},
                {guids::udp4_binding, "Udp4ServiceBinding"},
                {guids::udp4, "Udp4"},
                {guids::tcp4_binding, "Tcp4ServiceBinding"},
                {guids::tcp4, "Tcp4"},
                {guids::dns4_binding, "Dns4ServiceBinding"},
                {guids::dns4, "Dns4"},
                {guids::http_binding, "HttpServiceBinding"},
                {guids::http, "Http"},
                {guids::ip4_config2, "Ip4Config2"},
                {guids::simple_network, "SimpleNetwork"},
                {guids::pci_io, "PciIo"},
                {guids::pci_root_bridge_io, "PciRootBridgeIo"},
                {guids::hii_database, "HiiDatabase"},
                {guids::hii_string, "HiiString"},
                {guids::hii_package_list, "HiiPackageList"},
                {guids::block_io2, "BlockIo2"},
                {guids::disk_io2, "DiskIo2"},
                {guids::partition_info, "PartitionInfo"},
                {guids::disk_info, "DiskInfo"},
                {guids::graphics_output, "GraphicsOutput"},
                {guids::global_variable, "EfiGlobalVariable"},
                {guids::image_security_database, "ImageSecurityDatabase"},
                {guids::acpi1_table, "AcpiTable10"},
                {guids::acpi_table, "Acpi20Table"},
                {guids::smbios_table, "SmbiosTable"},
                {guids::smbios3_table, "Smbios3Table"},
                {guids::timestamp, "Timestamp"},
                {guids::reset_notification, "ResetNotification"},
                {guids::rng, "Rng"},
                {guids::tcg2, "Tcg2"},
                {guids::tcg2_final_events_table, "Tcg2FinalEventsTable"},
                {guids::tcg, "Tcg"},
                {guids::device_path_to_text, "DevicePathToText"},
                {guids::device_path_from_text, "DevicePathFromText"},
                {guids::device_path_utilities, "DevicePathUtilities"},
                {guids::mp_services, "MpServices"},
                {guids::edid_discovered, "EdidDiscovered"},
                {guids::edid_active, "EdidActive"},
                {guids::memory_attribute, "MemoryAttribute"},
                {guids::decompress, "Decompress"},
                {guids::acpi_table_protocol, "AcpiTable"},
                {guids::load_file, "LoadFile"},
                {guids::load_file2, "LoadFile2"},
                {guids::file_system_volume_label, "FileSystemVolumeLabel"},
                {guids::event_before_exit_boot_services, "EventBeforeExitBootServices"},
                {guids::unicode_collation, "UnicodeCollation"},
                {guids::unicode_collation2, "UnicodeCollation2"},
                {guids::security_arch, "SecurityArch"},
                {guids::security2_arch, "Security2Arch"},
                {guids::pkcs7_verify, "Pkcs7Verify"},
                {guids::hash2, "Hash2"},
                {guids::hash2_service_binding, "Hash2ServiceBinding"},
                {guids::event_exit_boot_services, "EventExitBootServices"},
                {guids::event_virtual_address_change, "EventVirtualAddressChange"},
            },
        };

        for (const auto& [known, name] : names)
        {
            if (known == id)
            {
                return name;
            }
        }

        return {};
    }
}
