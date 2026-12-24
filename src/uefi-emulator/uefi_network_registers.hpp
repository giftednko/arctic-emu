#pragma once

#include <cstddef>
#include <cstdint>

// The registers and descriptors of the network card (PCI/PCI-X Family of Gigabit Ethernet Controllers Software
// Developer's Manual), as the card and the firmware's driver of it have them.
namespace sogen::uefi::ethernet
{
    namespace reg
    {
        constexpr uint32_t control = 0x0000;
        constexpr uint32_t control_again = 0x0004;
        constexpr uint32_t status = 0x0008;
        constexpr uint32_t serial_control = 0x0010;
        constexpr uint32_t serial_read = 0x0014;
        constexpr uint32_t extended_control = 0x0018;
        constexpr uint32_t phy_access = 0x0020;

        constexpr uint32_t flow_low = 0x0028;
        constexpr uint32_t flow_high = 0x002C;
        constexpr uint32_t flow_type = 0x0030;

        constexpr uint32_t vlan_type = 0x0038;
        constexpr uint32_t causes = 0x00C0;
        constexpr uint32_t throttle = 0x00C4;
        constexpr uint32_t causes_set = 0x00C8;
        constexpr uint32_t mask_set = 0x00D0;
        constexpr uint32_t mask_clear = 0x00D8;
        constexpr uint32_t receive_control = 0x0100;
        constexpr uint32_t flow_time = 0x0170;

        constexpr uint32_t transmit_word = 0x0178;
        constexpr uint32_t transmit_control = 0x0400;
        constexpr uint32_t transmit_gap = 0x0410;

        constexpr uint32_t adaptive_gap = 0x0458;
        constexpr uint32_t lights = 0x0E00;
        constexpr uint32_t buffer_split = 0x1000;
        constexpr uint32_t flow_threshold_low = 0x2160;
        constexpr uint32_t flow_threshold_high = 0x2168;

        constexpr uint32_t receive_ring = 0x2800;
        constexpr uint32_t receive_ring_high = 0x2804;
        constexpr uint32_t receive_length = 0x2808;
        constexpr uint32_t receive_head = 0x2810;
        constexpr uint32_t receive_tail = 0x2818;
        constexpr uint32_t receive_delay = 0x2820;
        constexpr uint32_t receive_descriptors = 0x2828;
        constexpr uint32_t receive_delay_most = 0x282C;

        constexpr uint32_t small_packet = 0x2C00;

        constexpr uint32_t transmit_ring = 0x3800;
        constexpr uint32_t transmit_ring_high = 0x3804;
        constexpr uint32_t transmit_length = 0x3808;
        constexpr uint32_t transmit_head = 0x3810;
        constexpr uint32_t transmit_tail = 0x3818;
        constexpr uint32_t transmit_delay = 0x3820;
        constexpr uint32_t transmit_descriptors = 0x3828;
        constexpr uint32_t transmit_delay_most = 0x382C;
        constexpr uint32_t transmit_padding = 0x3830;

        constexpr uint32_t receive_sums = 0x5000;
        constexpr uint32_t multicast_table = 0x5200;
        constexpr uint32_t addresses = 0x5400;
        constexpr uint32_t vlan_table = 0x5600;
        constexpr uint32_t vlan_table_end = 0x5800;

        constexpr uint32_t wake_control = 0x5800;
        constexpr uint32_t wake_filter = 0x5808;
        constexpr uint32_t wake_status = 0x5810;

        constexpr uint32_t management = 0x5820;
        constexpr uint32_t packet_memory = 0x10000;
        constexpr uint32_t packet_memory_end = 0x20000;
    }

    // The counters, which are cleared by the reading of them.
    namespace counter
    {
        constexpr uint32_t first = 0x4000;
        constexpr uint32_t missed = 0x4010;

        constexpr uint32_t received_by_size = 0x405C;
        constexpr uint32_t received_good = 0x4074;
        constexpr uint32_t received_broadcast = 0x4078;
        constexpr uint32_t received_multicast = 0x407C;

        constexpr uint32_t sent_good = 0x4080;
        constexpr uint32_t received_good_octets = 0x4088;
        constexpr uint32_t sent_good_octets = 0x4090;
        constexpr uint32_t without_descriptors = 0x40A0;
        constexpr uint32_t too_long = 0x40AC;
        constexpr uint32_t received_octets = 0x40C0;
        constexpr uint32_t sent_octets = 0x40C8;
        constexpr uint32_t received = 0x40D0;

        constexpr uint32_t sent = 0x40D4;
        constexpr uint32_t sent_by_size = 0x40D8;
        constexpr uint32_t sent_multicast = 0x40F0;
        constexpr uint32_t sent_broadcast = 0x40F4;

        constexpr uint32_t segmented = 0x40F8;
        constexpr uint32_t end = 0x4100;
    }

    constexpr uint32_t control_full_duplex = 0x1;
    constexpr uint32_t control_detect_speed = 0x20;
    constexpr uint32_t control_link_up = 0x40;
    constexpr uint32_t control_gigabit = 0x200;
    constexpr uint32_t control_reset = 0x04000000;
    constexpr uint32_t control_vlan = 0x40000000;
    constexpr uint32_t control_phy_reset = 0x80000000;

    // Full duplex at a gigabit, on a bus of 32 bits at 33 MHz.
    constexpr uint32_t status_fixed = 0x781;
    constexpr uint32_t status_link = 0x2;

    constexpr uint32_t serial_clock = 0x1;
    constexpr uint32_t serial_select = 0x2;
    constexpr uint32_t serial_in = 0x4;
    constexpr uint32_t serial_out = 0x8;
    constexpr uint32_t serial_request = 0x40;
    constexpr uint32_t serial_grant = 0x80;
    constexpr uint32_t serial_present = 0x100;
    constexpr uint32_t serial_writable = 0x77;

    constexpr uint32_t cause_sent = 0x1;
    constexpr uint32_t cause_queue_empty = 0x2;
    constexpr uint32_t cause_link = 0x4;
    constexpr uint32_t cause_few_descriptors = 0x10;
    constexpr uint32_t cause_overrun = 0x40;
    constexpr uint32_t cause_received = 0x80;
    constexpr uint32_t cause_phy_access = 0x200;
    constexpr uint32_t cause_small_packet = 0x10000;

    constexpr uint32_t all_causes = 0x1F6DF;

    constexpr uint32_t receive_enabled = 0x2;
    constexpr uint32_t receive_all_single = 0x8;
    constexpr uint32_t receive_all_multicast = 0x10;
    constexpr uint32_t receive_long = 0x20;
    constexpr uint32_t receive_loopback = 0xC0;
    constexpr uint32_t receive_broadcast = 0x8000;
    constexpr uint32_t receive_vlan_filter = 0x40000;
    constexpr uint32_t receive_times_16 = 0x02000000;
    constexpr uint32_t receive_strips_crc = 0x04000000;

    constexpr uint32_t transmit_enabled = 0x2;
    constexpr uint32_t transmit_pads = 0x8;

    constexpr uint32_t sums_of_ip = 0x100;
    constexpr uint32_t sums_of_segments = 0x200;

    // The third double word of a descriptor for sending, and the options in its fourth.
    constexpr uint32_t command_end = 0x01000000;
    constexpr uint32_t command_crc = 0x02000000;
    constexpr uint32_t command_sum = 0x04000000;
    constexpr uint32_t command_segments = 0x04000000;
    constexpr uint32_t command_report = 0x18000000;
    constexpr uint32_t command_extended = 0x20000000;
    constexpr uint32_t command_vlan = 0x40000000;
    constexpr uint32_t command_delay = 0x80000000;

    constexpr uint32_t context_tcp = 0x01000000;
    constexpr uint32_t context_ipv4 = 0x02000000;
    constexpr uint32_t option_ip_sum = 0x100;
    constexpr uint32_t option_segment_sum = 0x200;

    constexpr uint8_t sent_done = 0x01;

    constexpr uint8_t received_done = 0x01;
    constexpr uint8_t received_end = 0x02;
    constexpr uint8_t received_no_sums = 0x04;
    constexpr uint8_t received_vlan = 0x08;
    constexpr uint8_t received_segment_sum = 0x20;
    constexpr uint8_t received_ip_sum = 0x40;
    constexpr uint8_t received_inexact = 0x80;

    constexpr uint8_t error_segment_sum = 0x20;
    constexpr uint8_t error_ip_sum = 0x40;

    constexpr uint32_t descriptor_size = 16;
    constexpr size_t ethernet_header = 14;
}
