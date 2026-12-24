#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

// The registers of the devices a PC has kept since its first models, at the ports they have had since: the clock with
// its memory (Motorola MC146818A), the pair of interrupt controllers (Intel 8259A), the interval timer (Intel 8254) and
// the serial port (National PC16550D), and what the chipset adds to them (Intel I/O Controller Hub 9).

namespace sogen::uefi
{
    // The old bus of a PC. An access to one of its ports takes a microsecond, whoever answers. The devices on it hold
    // one of sixteen lines, which both kinds of interrupt controller have: line 0, the interval timer's, is line 2 of
    // the I/O APIC, whose line 0 is the output of the old pair.
    namespace legacy
    {
        constexpr uint64_t nanoseconds_per_access = 1'000;
        constexpr uint32_t lines = 16;
        constexpr uint32_t timer_line = 0;
        constexpr uint32_t cascade_line = 2;
        constexpr uint32_t clock_line = 8;
        constexpr uint32_t timer_line_of_io_apic = 2;
        constexpr uint32_t controllers_line_of_io_apic = 0;
    }

    namespace cmos
    {
        // The number of a byte, whose highest bit masks the non-maskable interrupt, and the byte; and the same for the
        // chipset's second bank. The chipset has each a second time, where the numbers can be read back.
        constexpr uint16_t first_port = 0x70;
        constexpr uint16_t index_port = 0x70;
        constexpr uint16_t data_port = 0x71;
        constexpr uint16_t upper_index_port = 0x72;
        constexpr uint16_t upper_data_port = 0x73;
        constexpr uint16_t readable_index_port = 0x74;
        constexpr uint16_t second_data_port = 0x75;
        constexpr uint16_t readable_upper_index_port = 0x76;
        constexpr uint16_t second_upper_data_port = 0x77;
        constexpr uint16_t ports = 8;
        constexpr uint8_t non_maskable_masked = 0x80;
        constexpr size_t bank_size = 0x80;

        constexpr size_t seconds = 0x00;
        constexpr size_t seconds_alarm = 0x01;
        constexpr size_t minutes = 0x02;
        constexpr size_t minutes_alarm = 0x03;
        constexpr size_t hours = 0x04;
        constexpr size_t hours_alarm = 0x05;
        constexpr size_t day_of_week = 0x06;
        constexpr size_t day_of_month = 0x07;
        constexpr size_t month = 0x08;
        constexpr size_t year = 0x09;

        constexpr size_t register_a = 0x0A;
        constexpr size_t register_b = 0x0B;
        constexpr size_t register_c = 0x0C;
        constexpr size_t register_d = 0x0D;

        constexpr uint8_t afternoon = 0x80;

        // An alarm byte with both of its highest bits set matches anything.
        constexpr uint8_t any_time = 0xC0;

        // Register A: an update is in progress, the divider chain that makes a second of the 32.768 kHz of the crystal,
        // and the rate of the periodic interrupt.
        constexpr uint8_t update_in_progress = 0x80;
        constexpr uint8_t divider = 0x70;
        constexpr uint8_t divider_running = 0x20;
        constexpr uint8_t rate = 0x0F;
        constexpr uint8_t firmware_register_a = 0x26;

        constexpr uint8_t updates_stopped = 0x80;
        constexpr uint8_t periodic_interrupt = 0x40;
        constexpr uint8_t alarm_interrupt = 0x20;
        constexpr uint8_t update_interrupt = 0x10;
        constexpr uint8_t interrupts = periodic_interrupt | alarm_interrupt | update_interrupt;
        constexpr uint8_t binary = 0x04;
        constexpr uint8_t whole_day = 0x02;

        constexpr uint8_t interrupt_requested = 0x80;

        // Register D: the battery is good; and the chipset's addition, the day of the month of the alarm, or 0 for any.
        constexpr uint8_t battery_good = 0x80;
        constexpr uint8_t alarm_day = 0x3F;

        // The bytes of a PC's firmware: why the processor was reset, the equipment, the memory below 1 MiB and above it
        // in KiB, what lies above 16 MiB in units of 64 KiB, the sum of the bytes from 0x10 to 0x2D with its high half
        // first, and the century.
        constexpr size_t shutdown_status = 0x0F;
        constexpr size_t equipment = 0x14;
        constexpr size_t base_memory = 0x15;
        constexpr size_t extended_memory = 0x17;
        constexpr size_t first_summed = 0x10;
        constexpr size_t last_summed = 0x2D;
        constexpr size_t checksum = 0x2E;
        constexpr size_t extended_memory_found = 0x30;
        constexpr size_t century = 0x32;
        constexpr size_t memory_above_16_megabytes = 0x34;

        // A coprocessor and a mouse; no floppy drives.
        constexpr uint8_t equipment_value = 0x06;

        // From the rise of the "update in progress" bit to the update, and the update itself.
        constexpr uint64_t before_update = 244'000;
        constexpr uint64_t update_length = 1'984'000;
    }

    namespace pic
    {
        constexpr uint16_t master_port = 0x20;
        constexpr uint16_t slave_port = 0xA0;

        // The chipset's register of the lines that are levels, one byte for each controller; the lines of the timer,
        // the keyboard, the cascade, the clock and the coprocessor are always edges.
        constexpr uint16_t trigger_port = 0x4D0;
        constexpr std::array<uint8_t, 2> trigger_bits{0xF8, 0xDE};

        // The first initialization command word, told from the operation command words by a bit.
        constexpr uint8_t initialize = 0x10;
        constexpr uint8_t needs_fourth_word = 0x01;
        constexpr uint8_t alone = 0x02;
        constexpr uint8_t base_bits = 0xF8;
        constexpr uint8_t automatic_end = 0x02;
        constexpr uint8_t special_nesting = 0x10;
        constexpr uint8_t of_8086 = 0x01;

        // The second operation command word: a rotation, a line that is named, and the end of an interrupt.
        constexpr uint8_t rotate = 0x80;
        constexpr uint8_t specific = 0x40;
        constexpr uint8_t end_of_interrupt = 0x20;
        constexpr uint8_t line_bits = 0x07;

        // The third one.
        constexpr uint8_t third_word = 0x08;
        constexpr uint8_t sets_special_mask = 0x40;
        constexpr uint8_t special_mask = 0x20;
        constexpr uint8_t poll = 0x04;
        constexpr uint8_t selects_register = 0x02;
        constexpr uint8_t in_service_register = 0x01;
        constexpr uint8_t poll_found_one = 0x80;

        // The vectors the firmware leaves the lines at, all of them masked.
        constexpr uint8_t firmware_master_base = 0x68;
        constexpr uint8_t firmware_slave_base = 0x70;
    }

    // The ways of the chipset's eight pins PIRQA to PIRQH, which the interrupt pins of the PCI functions are wired to
    // (Intel I/O Controller Hub 9, 5.8.6 and 13.1). Each is a line of its own of the I/O APIC, and a register of the
    // bridge to the old devices leads it to a line of the old interrupt controllers, or to none.
    namespace pin_routes
    {
        constexpr uint32_t first_line_of_io_apic = 16;
        constexpr std::array<uint8_t, 8> registers{0x60, 0x61, 0x62, 0x63, 0x68, 0x69, 0x6A, 0x6B};
        constexpr uint8_t leads_nowhere = 0x80;
        constexpr uint8_t line = 0x0F;
        constexpr uint8_t writable = leads_nowhere | line;

        // The lines a register can name, a bit for each: 3 to 7, 9 to 12, 14 and 15. And those of them that are
        // nobody's here.
        constexpr uint16_t possible_lines = 0xDEF8;
        constexpr uint16_t free_lines = 0xCCE8;

        // Where the firmware leads the pins, in turn.
        constexpr std::array<uint8_t, 2> firmware_lines{11, 10};
    }

    namespace pit
    {
        constexpr uint16_t first_port = 0x40;
        constexpr uint16_t control_port = 0x43;

        // The timer counts a twelfth of the 14.31818 MHz of a PC's clock, of which the power management timer counts a
        // quarter.
        constexpr uint64_t power_ticks_per_clock = 3;

        // The control word: the counter - or the read-back command -, which bytes of a count are moved, the mode, and
        // decimal counting.
        constexpr uint32_t counter_shift = 6;
        constexpr uint8_t read_back = 3;

        constexpr uint32_t access_shift = 4;
        constexpr uint8_t access_latch = 0;
        constexpr uint8_t access_low = 1;
        constexpr uint8_t access_high = 2;
        constexpr uint8_t access_both = 3;

        constexpr uint32_t mode_shift = 1;
        constexpr uint8_t decimal = 0x01;
        constexpr uint8_t keeps_count = 0x20;
        constexpr uint8_t keeps_status = 0x10;
        constexpr uint8_t status_output = 0x80;
        constexpr uint8_t status_null_count = 0x40;

        // The register beside the keyboard controller: the gate of counter 2 and its way to the speaker, the two
        // sources of the non-maskable interrupt switched off, a bit that changes with every refresh of the memory, and
        // the output of counter 2.
        constexpr uint16_t control_and_status_port = 0x61;
        constexpr uint8_t speaker_gate = 0x01;
        constexpr uint8_t writable = 0x0F;
        constexpr uint8_t refresh_toggle = 0x10;
        constexpr uint8_t speaker_output = 0x20;
    }

    namespace uart
    {
        constexpr uint16_t first_port = 0x3F8;
        constexpr uint16_t ports = 8;
        constexpr uint32_t line = 4;
        constexpr uint64_t clock_frequency = 1'843'200;
        constexpr uint64_t clocks_per_bit = 16;
        constexpr uint64_t fastest = clock_frequency / clocks_per_bit;

        constexpr uint16_t data = 0;
        constexpr uint16_t interrupt_enable = 1;
        constexpr uint16_t interrupt_identification = 2;
        constexpr uint16_t fifo_control = 2;
        constexpr uint16_t line_control = 3;
        constexpr uint16_t modem_control = 4;
        constexpr uint16_t line_status = 5;
        constexpr uint16_t modem_status = 6;
        constexpr uint16_t scratch = 7;

        constexpr uint8_t data_interrupt = 0x01;
        constexpr uint8_t transmitter_interrupt = 0x02;
        constexpr uint8_t line_interrupt = 0x04;
        constexpr uint8_t modem_interrupt = 0x08;
        constexpr uint8_t interrupt_enable_bits = 0x0F;

        // What the identification register says, the most urgent first.
        constexpr uint8_t says_line_status = 0x06;
        constexpr uint8_t says_data = 0x04;
        constexpr uint8_t says_timeout = 0x0C;
        constexpr uint8_t says_transmitter_empty = 0x02;
        constexpr uint8_t says_modem_status = 0x00;
        constexpr uint8_t says_nothing = 0x01;
        constexpr uint8_t says_fifos = 0xC0;

        constexpr uint8_t fifos_enabled = 0x01;
        constexpr uint8_t clear_receiver = 0x02;
        constexpr uint8_t clear_transmitter = 0x04;
        constexpr uint32_t trigger_shift = 6;
        constexpr std::array<uint8_t, 4> trigger_levels{1, 4, 8, 14};
        constexpr size_t fifo_size = 16;

        constexpr uint8_t character_length = 0x03;
        constexpr uint8_t more_stop_bits = 0x04;

        constexpr uint8_t parity = 0x08;
        constexpr uint8_t parity_even = 0x10;
        constexpr uint8_t parity_stuck = 0x20;

        constexpr uint8_t sends_break = 0x40;
        constexpr uint8_t divisor_access = 0x80;
        constexpr uint8_t eight_bits = 0x03;

        constexpr uint8_t terminal_ready = 0x01;
        constexpr uint8_t request_to_send = 0x02;
        constexpr uint8_t first_output = 0x04;

        // The second output of the part is what lets its interrupt onto the line in a PC.
        constexpr uint8_t second_output = 0x08;
        constexpr uint8_t loopback = 0x10;
        constexpr uint8_t modem_control_bits = 0x1F;

        constexpr uint8_t data_ready = 0x01;
        constexpr uint8_t overrun = 0x02;
        constexpr uint8_t parity_error = 0x04;
        constexpr uint8_t framing_error = 0x08;
        constexpr uint8_t break_received = 0x10;
        constexpr uint8_t character_errors = parity_error | framing_error | break_received;
        constexpr uint8_t transmitter_empty = 0x20;
        constexpr uint8_t transmitter_idle = 0x40;
        constexpr uint8_t error_in_fifo = 0x80;

        constexpr uint8_t clear_to_send = 0x10;
        constexpr uint8_t data_set_ready = 0x20;
        constexpr uint8_t ring = 0x40;
        constexpr uint8_t carrier = 0x80;

        // The lower half of the modem status register says which line of the upper half has changed since it was read,
        // and of the ring that it has ended.
        constexpr uint32_t changed_shift = 4;
        constexpr uint8_t ring_ended = 0x04;
    }

    // What the board of a PC has at old ports besides: the port a firmware shows its progress at, and the chipset's
    // with the gate of address line 20 and the reset of the processor.
    namespace board
    {
        constexpr uint16_t progress_port = 0x80;
        constexpr uint16_t control_port = 0x92;
        constexpr uint8_t reset_processor = 0x01;
        constexpr uint8_t address_line_20 = 0x02;

        // The super I/O controllers a program looks for at these pairs of ports are not there.
        constexpr std::array<uint16_t, 2> super_io_ports{0x2E, 0x4E};
    }

    namespace acpi::generic_address
    {
        constexpr uint64_t size = 0x0C;
    }

    // The two tables that tell a system of a serial port: the one a console is on (Serial Port Console Redirection
    // Table, revision 4) and the one a debugger is on (Debug Port Table 2).
    namespace acpi::spcr
    {
        constexpr uint64_t interface_type = 0x24;
        constexpr uint64_t base_address = 0x28;
        constexpr uint64_t interrupt_type = 0x34;
        constexpr uint64_t line = 0x35;
        constexpr uint64_t global_interrupt = 0x36;
        constexpr uint64_t baud_rate = 0x3A;
        constexpr uint64_t parity = 0x3B;
        constexpr uint64_t stop_bits = 0x3C;
        constexpr uint64_t flow_control = 0x3D;
        constexpr uint64_t terminal_type = 0x3E;
        constexpr uint64_t pci_device_id = 0x40;
        constexpr uint64_t pci_vendor_id = 0x42;
        constexpr uint64_t clock_frequency = 0x4C;
        constexpr uint64_t precise_baud_rate = 0x50;
        constexpr uint64_t name_length = 0x54;
        constexpr uint64_t name_offset = 0x56;
        constexpr uint64_t size = 0x58;
        constexpr uint8_t revision = 4;
        constexpr uint8_t both_controllers = 0x03;
        constexpr uint8_t rate_115200 = 7;
        constexpr uint8_t vt_utf8 = 2;
    }

    namespace acpi::dbg2
    {
        constexpr uint64_t first_device = 0x24;
        constexpr uint64_t devices = 0x28;
        constexpr uint64_t size = 0x2C;
        constexpr uint8_t revision = 0;

        namespace device
        {
            constexpr uint64_t length = 0x01;
            constexpr uint64_t addresses = 0x03;
            constexpr uint64_t name_length = 0x04;
            constexpr uint64_t name_offset = 0x06;
            constexpr uint64_t port_type = 0x0C;
            constexpr uint64_t port_subtype = 0x0E;
            constexpr uint64_t address_offset = 0x12;
            constexpr uint64_t address_size_offset = 0x14;
            constexpr uint64_t size = 0x16;
            constexpr uint16_t serial = 0x8000;
            constexpr uint16_t full_16550 = 0x0000;
        }
    }
}
