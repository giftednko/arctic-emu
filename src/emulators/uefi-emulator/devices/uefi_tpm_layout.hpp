#pragma once

#include <cstdint>
#include <string_view>

// The registers of a TPM 2.0 in a PC (TCG PC Client Platform TPM Profile 1.05): a page for each of the five localities,
// with the registers of the one of its two interfaces that is selected.
namespace sogen::uefi::tpm_device
{
    constexpr uint64_t address = 0xFED40000;
    constexpr uint32_t localities = 5;
    constexpr uint32_t page = 0x1000;
    constexpr uint32_t size = localities * page;

    // Not assigned to a maker of TPMs: "AR".
    constexpr uint16_t vendor = 0x4152;
    constexpr uint16_t device = 0x0001;
    constexpr uint8_t revision = 1;

    // Where the firmware leads its interrupt.
    constexpr uint32_t interrupt_line = 5;

    // The machine's own TPM is the one its manufacturer makes from this.
    constexpr std::string_view seed{"The TPM of the machine"};

    // The same at both interfaces: what the TPM has, and which of the two answers after the next reset.
    constexpr uint32_t interface_identifier = 0x30;

    namespace identifier
    {
        constexpr uint32_t crb = 1U << 0;
        constexpr uint32_t crb_version = 1U << 4;
        constexpr uint32_t five_localities = 1U << 8;
        constexpr uint32_t goes_from_completion_to_ready = 1U << 9;
        constexpr uint32_t transfers_64_bytes = 3U << 11;
        constexpr uint32_t has_fifo = 1U << 13;
        constexpr uint32_t has_crb = 1U << 14;
        constexpr uint32_t selector_shift = 17;
        constexpr uint32_t selector = 3U << selector_shift;
        constexpr uint32_t locked = 1U << 19;
        constexpr uint32_t revision_shift = 24;
    }

    constexpr uint32_t interrupts_enabled = 1U << 31;

    namespace fifo
    {
        constexpr uint32_t access = 0x00;
        constexpr uint32_t interrupt_enable = 0x08;
        constexpr uint32_t interrupt_vector = 0x0C;
        constexpr uint32_t interrupt_status = 0x10;
        constexpr uint32_t capability = 0x14;
        constexpr uint32_t status = 0x18;

        // The registers of locality 4 that a processor's dynamic start writes to.
        constexpr uint32_t hash_end = 0x20;
        constexpr uint32_t hash_start = 0x28;
        constexpr uint32_t data = 0x24;
        constexpr uint32_t wide_data = 0x80;
        constexpr uint32_t wide_data_size = 0x40;
        constexpr uint32_t vendor_and_device = 0xF00;
        constexpr uint32_t revision = 0xF04;

        constexpr uint32_t depth = 64;

        namespace access_bit
        {
            constexpr uint32_t no_dynamic_start = 1U << 0;
            constexpr uint32_t request = 1U << 1;
            constexpr uint32_t others_wait = 1U << 2;
            constexpr uint32_t seize = 1U << 3;
            constexpr uint32_t seized = 1U << 4;
            constexpr uint32_t active = 1U << 5;
            constexpr uint32_t valid = 1U << 7;
        }

        namespace status_bit
        {
            constexpr uint32_t retry_response = 1U << 1;
            constexpr uint32_t self_test_done = 1U << 2;
            constexpr uint32_t expects_data = 1U << 3;
            constexpr uint32_t data_available = 1U << 4;
            constexpr uint32_t go = 1U << 5;
            constexpr uint32_t ready = 1U << 6;
            constexpr uint32_t valid = 1U << 7;
            constexpr uint32_t burst_shift = 8;
            constexpr uint32_t cancel = 1U << 24;
            constexpr uint32_t reset_establishment = 1U << 25;
            constexpr uint32_t family_2_0 = 1U << 26;
        }

        // The same places in the registers that enable an interrupt, tell of it, and say that there is one.
        namespace interrupt
        {
            constexpr uint32_t data_available = 1U << 0;
            constexpr uint32_t status_valid = 1U << 1;
            constexpr uint32_t locality_changed = 1U << 2;
            constexpr uint32_t ready = 1U << 7;
            constexpr uint32_t all = data_available | status_valid | locality_changed | ready;

            constexpr uint32_t polarity = 3U << 3;
            constexpr uint32_t low_level = 1U << 3;
            constexpr uint32_t line = 0xF;
        }

        // All four interrupts with a high or a low level or either edge, a count of bytes that changes, transfers of 64
        // bytes, and the version of the profile.
        constexpr uint32_t capabilities = interrupt::all | (0xFU << 3) | (3U << 9) | (3U << 28);
    }

    namespace crb
    {
        constexpr uint32_t locality_state = 0x00;
        constexpr uint32_t locality_control = 0x08;
        constexpr uint32_t locality_status = 0x0C;

        // The control area, to which the ACPI table leads.
        constexpr uint32_t control = 0x40;
        constexpr uint32_t request = 0x40;
        constexpr uint32_t status = 0x44;
        constexpr uint32_t cancel = 0x48;
        constexpr uint32_t start = 0x4C;
        constexpr uint32_t interrupt_enable = 0x50;
        constexpr uint32_t interrupt_status = 0x54;

        constexpr uint32_t command_size = 0x58;
        constexpr uint32_t command_low = 0x5C;
        constexpr uint32_t command_high = 0x60;

        constexpr uint32_t response_size = 0x64;
        constexpr uint32_t response_low = 0x68;
        constexpr uint32_t response_high = 0x6C;

        constexpr uint32_t buffer = 0x80;
        constexpr uint32_t buffer_size = page - buffer;

        namespace state_bit
        {
            constexpr uint32_t no_dynamic_start = 1U << 0;
            constexpr uint32_t assigned = 1U << 1;
            constexpr uint32_t active_shift = 2;
            constexpr uint32_t valid = 1U << 7;
        }

        namespace control_bit
        {
            constexpr uint32_t request = 1U << 0;
            constexpr uint32_t relinquish = 1U << 1;
            constexpr uint32_t seize = 1U << 2;
            constexpr uint32_t reset_establishment = 1U << 3;

            // What the same bits are at locality 4.
            constexpr uint32_t hash_start = 1U << 0;
            constexpr uint32_t hash_data = 1U << 1;
            constexpr uint32_t hash_end = 1U << 2;
        }

        constexpr uint32_t granted = 1U << 0;
        constexpr uint32_t seized = 1U << 1;
        constexpr uint32_t command_ready = 1U << 0;
        constexpr uint32_t go_idle = 1U << 1;
        constexpr uint32_t idle = 1U << 1;

        namespace interrupt
        {
            constexpr uint32_t finished = 1U << 0;
            constexpr uint32_t ready = 1U << 1;
            constexpr uint32_t establishment_reset = 1U << 2;
            constexpr uint32_t locality_changed = 1U << 3;
            constexpr uint32_t all = finished | ready | establishment_reset | locality_changed;
        }
    }

    // The description table for the system (TCG ACPI Specification).
    namespace acpi_table
    {
        constexpr std::string_view signature{"TPM2"};
        constexpr uint8_t revision = 4;
        constexpr uint32_t control_address = 40;
        constexpr uint32_t start_method = 48;
        constexpr uint32_t log_size = 64;
        constexpr uint32_t log_address = 68;
        constexpr uint32_t size = 76;

        constexpr uint32_t starts_by_fifo = 6;
        constexpr uint32_t starts_by_crb = 7;
    }
}
