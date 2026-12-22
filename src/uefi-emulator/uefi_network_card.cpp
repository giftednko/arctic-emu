#include "uefi_network_card.hpp"

#include "uefi_archive.hpp"

#include <algorithm>
#include <cstring>
#include <limits>

namespace sogen
{
    namespace
    {
        constexpr uint32_t register_window = 0x20000;
        constexpr uint32_t port_window = 0x40;
        constexpr uint32_t register_address = 0xFEBC0000;
        constexpr uint32_t port_address = 0xC000;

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
        constexpr size_t smallest_frame = 60;
        constexpr size_t largest_frame = 1518;
        constexpr size_t largest_packet = 0x100000;
        constexpr size_t crc_size = 4;
        constexpr size_t vlan_tag = 4;
        constexpr size_t ethernet_header = 14;

        constexpr uint64_t delay_unit = 1024;
        constexpr uint64_t throttle_unit = 256;
        // From the write of a tail to the first descriptor that is read for it.
        constexpr uint64_t reaction_time = 1000;
        constexpr uint64_t negotiation_time = 100'000'000;

        constexpr uint32_t phy_number = 1;
        constexpr uint16_t phy_reset = 0x8000;
        constexpr uint16_t phy_loopback = 0x4000;
        constexpr uint16_t phy_negotiates = 0x1000;
        constexpr uint16_t phy_powered_down = 0x0800;
        constexpr uint16_t phy_restart = 0x0200;
        constexpr uint16_t phy_link = 0x0004;
        constexpr uint16_t phy_negotiated = 0x0020;

        namespace phy
        {
            constexpr size_t control = 0;
            constexpr size_t status = 1;
            constexpr size_t special_status = 17;
        }

        // Its PHY is a Marvell 88E1011, as IEEE 802.3 (22.2.4) has the first sixteen registers, with a partner that can
        // everything it can.
        constexpr std::array<uint16_t, 32> initial_phy{
            0x1140, 0x7949, 0x0141, 0x0C20, 0x0DE1, 0x45E1, 0x0007, 0x2001, 0x0000, 0x0E00, 0x3C00,
            0x0000, 0x0000, 0x0000, 0x0000, 0x3000, 0x0360, 0x0000, 0x0000, 0x0000, 0x0D60,
        };
        // What a program can write of each.
        constexpr std::array<uint16_t, 32> writable_phy{
            0xFFFF, 0x0000, 0x0000, 0x0000, 0xFFFF, 0x0000, 0x0000, 0xFFFF, 0x0000, 0xFFFF, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000,
            0xFFFF, 0x0000, 0xFFFF, 0x0000, 0xFFFF, 0x0000, 0x0000, 0x0000, 0xFFFF, 0xFFFF, 0xFFFF, 0x0000, 0x0000, 0xFFFF, 0xFFFF, 0x0000,
        };
        constexpr uint16_t special_connected = 0xAC00;
        constexpr uint16_t special_apart = 0x8000;

        constexpr size_t settings_words = 64;
        constexpr uint16_t settings_sum = 0xBABA;

        uint16_t get16(const std::span<const uint8_t> data, const size_t offset)
        {
            return offset + 2 <= data.size() ? static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]) : uint16_t{0};
        }

        uint32_t get32(const std::span<const uint8_t> data, const size_t offset)
        {
            return (uint32_t{get16(data, offset)} << 16) | get16(data, offset + 2);
        }

        void set16(const std::span<uint8_t> data, const size_t offset, const uint32_t value)
        {
            if (offset + 2 <= data.size())
            {
                data[offset] = static_cast<uint8_t>(value >> 8);
                data[offset + 1] = static_cast<uint8_t>(value);
            }
        }

        void set32(const std::span<uint8_t> data, const size_t offset, const uint32_t value)
        {
            set16(data, offset, value >> 16);
            set16(data, offset + 2, value);
        }

        uint16_t folded(uint64_t sum)
        {
            while ((sum >> 16) != 0)
            {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            return static_cast<uint16_t>(sum);
        }

        uint64_t sum_of(const std::span<const uint8_t> data)
        {
            uint64_t sum{};
            for (size_t i = 0; i < data.size(); ++i)
            {
                sum += (i & 1) != 0 ? uint64_t{data[i]} : uint64_t{data[i]} << 8;
            }
            return sum;
        }

        // Sums from `start` to the byte `last`, or to the end for 0, on top of what is in the field already.
        void insert_sum(const std::span<uint8_t> data, const uint32_t start, const uint32_t field, const uint32_t last)
        {
            const auto end = last == 0 ? data.size() : std::min<size_t>(size_t{last} + 1, data.size());
            if (start >= end || field + size_t{2} > data.size())
            {
                return;
            }
            const auto sum = static_cast<uint16_t>(~folded(sum_of(data.subspan(start, end - start))));
            set16(data, field, sum == 0 ? 0xFFFF : sum);
        }

        uint32_t crc_of(const std::span<const uint8_t> data)
        {
            uint32_t crc = 0xFFFFFFFF;
            for (const auto byte : data)
            {
                crc ^= byte;
                for (int bit = 0; bit < 8; ++bit)
                {
                    crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0xEDB88320 : 0);
                }
            }
            return ~crc;
        }

        bool is_broadcast(const std::span<const uint8_t> data)
        {
            return std::ranges::all_of(data.first(6), [](const uint8_t byte) { return byte == 0xFF; });
        }

        // The bits of a register that keeps what is written to it, and has no effect but by what is in it then.
        uint32_t kept_bits(const uint32_t offset)
        {
            switch (offset)
            {
            case reg::extended_control:
            case reg::flow_low:
            case reg::transmit_word:
            case reg::transmit_gap:
            case reg::lights:
            case reg::receive_ring_high:
            case reg::transmit_ring_high:
            case reg::receive_descriptors:
            case reg::transmit_descriptors:
            case reg::transmit_padding:
            case reg::wake_control:
            case reg::wake_filter:
            case reg::management:
                return 0xFFFFFFFF;
            case reg::flow_high:
            case reg::flow_type:
            case reg::vlan_type:
            case reg::flow_time:
            case reg::adaptive_gap:
            case reg::buffer_split:
            case reg::throttle:
            case reg::receive_head:
            case reg::transmit_head:
            case reg::receive_delay_most:
            case reg::transmit_delay:
            case reg::transmit_delay_most:
                return 0xFFFF;
            case reg::flow_threshold_low:
            case reg::flow_threshold_high:
                return 0x8000FFF8;
            case reg::receive_ring:
            case reg::transmit_ring:
                return 0xFFFFFFF0;
            case reg::receive_length:
            case reg::transmit_length:
                return 0xFFF80;
            case reg::small_packet:
                return 0xFFF;
            case reg::receive_sums:
                return 0x3FF;
            default:
                break;
            }
            if (offset >= reg::multicast_table && offset < reg::addresses)
            {
                return 0xFFFFFFFF;
            }
            if (offset >= reg::addresses && offset < reg::addresses + 0x80)
            {
                return (offset & 4) != 0 ? 0x8003FFFF : 0xFFFFFFFF;
            }
            if (offset >= reg::vlan_table && offset < reg::vlan_table_end)
            {
                return 0xFFFFFFFF;
            }
            return offset >= reg::packet_memory && offset < reg::packet_memory_end ? 0xFFFFFFFF : 0;
        }

        bool is_counter(const uint32_t offset)
        {
            return offset >= counter::first && offset < counter::end;
        }

        // The high half of a counter of 64 bits, with which the whole is cleared.
        bool is_high_half(const uint32_t offset)
        {
            return offset == counter::received_good_octets + 4 || offset == counter::sent_good_octets + 4 ||
                   offset == counter::received_octets + 4 || offset == counter::sent_octets + 4;
        }

        void sooner(std::optional<uint64_t>& next, const std::optional<uint64_t>& other)
        {
            if (other && (!next || *other < *next))
            {
                next = other;
            }
        }

        bool is_due(std::optional<uint64_t>& time, const uint64_t now)
        {
            if (!time || *time > now)
            {
                return false;
            }
            time.reset();
            return true;
        }
    }

    network_card::network_card(pci_connection machine, uefi::virtual_lan::host network)
        : machine_(std::move(machine)),
          lan_(std::move(network)),
          registers_(register_window / sizeof(uint32_t)),
          phy_(initial_phy)
    {
        // The firmware came up a while ago, and so did the link.
        this->phy_[phy::status] |= phy_link | phy_negotiated;
        this->phy_[phy::special_status] = special_connected;
        this->reset();
    }

    std::optional<uefi_device::pci_identity> network_card::pci() const
    {
        return pci_identity{
            .device = pci_device,
            .function = 0,
            .vendor = 0x8086,
            .id = 0x100E,
            .revision = 2,
            .base_class = 0x02,
            .subclass = 0x00,
            .interface = 0x00,
            .subsystem_vendor = 0x8086,
            .subsystem = 0x001E,
            .interrupt_line = interrupt_line,
            .windows = {{.base_register = 0, .size = register_window, .of_ports = false, .address = register_address},
                        {.base_register = 2, .size = port_window, .of_ports = true, .address = port_address}},
        };
    }

    uint32_t& network_card::at(const uint32_t offset)
    {
        return this->registers_[offset / sizeof(uint32_t)];
    }

    uint32_t network_card::at(const uint32_t offset) const
    {
        return this->registers_[offset / sizeof(uint32_t)];
    }

    void network_card::reset()
    {
        std::ranges::fill(this->registers_, 0);
        this->at(reg::control) = control_full_duplex | control_detect_speed | control_link_up | control_gigabit;
        this->at(reg::buffer_split) = 0x00100030;
        this->at(reg::transmit_gap) = 0x00602006;
        this->at(reg::lights) = 0x07068302;
        const auto high = uint32_t{address[4]} | (uint32_t{address[5]} << 8);
        this->at(reg::addresses) =
            uint32_t{address[0]} | (uint32_t{address[1]} << 8) | (uint32_t{address[2]} << 16) | (uint32_t{address[3]} << 24);
        this->at(reg::addresses + 4) = high | 0x80000000;

        this->causes_ = 0;
        this->causes_enabled_ = 0;
        this->serial_control_ = 0;
        this->serial_bits_ = 0;
        this->serial_input_ = 0;
        this->serial_output_ = serial_out;
        for (auto* time :
             {&this->work_at_, &this->received_at_, &this->receive_deadline_, &this->sent_at_, &this->sent_deadline_, &this->interrupt_at_})
        {
            time->reset();
        }
        this->packet_.clear();
        this->packet_options_ = 0;
        this->offloads_ = {};
        this->received_.clear();
        this->received_bytes_ = 0;
        this->update_interrupt(this->last_interrupt_);
    }

    bool network_card::is_connected() const
    {
        return (this->at(reg::control) & control_link_up) != 0 &&
               (this->phy_[phy::special_status] & special_connected) == special_connected;
    }

    // --[ The card's own memory and its PHY ]-------------------------------------------------------------------------

    // The card's address, what it is on the bus, and the sum that says the words are what was written.
    uint16_t network_card::settings_word(const size_t index) const
    {
        const auto word = [](const size_t which) -> uint16_t {
            constexpr size_t address_words = 3;
            if (which < address_words)
            {
                return static_cast<uint16_t>(address[2 * which] | (address[2 * which + 1] << 8));
            }
            switch (which)
            {
            case 0x0A:
                return 0x4408;
            case 0x0B:
                return 0x001E;
            case 0x0C:
            case 0x0E:
                return 0x8086;
            case 0x0D:
                return 0x100E;
            case 0x0F:
                return 0x3040;
            default:
                return which >= 0x11 && which < settings_words - 1 ? 0xFFFF : 0x0000;
            }
        };
        if (index != settings_words - 1)
        {
            return index < settings_words ? word(index) : uint16_t{0};
        }
        uint32_t sum = settings_sum;
        for (size_t i = 0; i < settings_words - 1; ++i)
        {
            sum -= word(i);
        }
        return static_cast<uint16_t>(sum);
    }

    // The memory is one of the 93C46 kind: with every rise of the clock it takes a bit - a one to begin with, two of what to do
    // and six of the address, the highest first -, and hands out the bits of the word behind.
    void network_card::write_serial_control(const uint32_t value)
    {
        constexpr uint32_t command_bits = 9;
        constexpr uint32_t reads = 6;
        const auto before = std::exchange(this->serial_control_, value & serial_writable);
        if ((value & serial_select) == 0)
        {
            this->serial_bits_ = 0;
            this->serial_input_ = 0;
            this->serial_output_ = serial_out;
            return;
        }
        if ((before & serial_clock) != 0 || (value & serial_clock) == 0)
        {
            return;
        }

        if (this->serial_bits_ < command_bits)
        {
            const uint32_t bit = (value & serial_in) != 0 ? 1 : 0;
            if (this->serial_bits_ == 0 && bit == 0)
            {
                return;
            }
            this->serial_input_ = (this->serial_input_ << 1) | bit;
            ++this->serial_bits_;
            const auto is_read = (this->serial_input_ >> 6) == reads;
            this->serial_output_ = this->serial_bits_ == command_bits && is_read ? 0 : serial_out;
            return;
        }
        if ((this->serial_input_ >> 6) != reads)
        {
            return;
        }
        const auto place = this->serial_bits_++ - command_bits;
        const auto word = this->settings_word((this->serial_input_ + place / 16) % settings_words);
        this->serial_output_ = ((word >> (15 - place % 16)) & 1) != 0 ? serial_out : 0;
    }

    void network_card::access_phy(const uint32_t value)
    {
        constexpr uint32_t writes = 0x04000000;
        constexpr uint32_t reads = 0x08000000;
        constexpr uint32_t ready = 0x10000000;
        constexpr uint32_t interrupts = 0x20000000;
        constexpr uint32_t error = 0x40000000;
        const auto index = (value >> 16) & 0x1F;
        auto result = (value & ~error) | ready;
        if (((value >> 21) & 0x1F) != phy_number)
        {
            result |= error;
        }
        else if ((value & reads) != 0)
        {
            result = (result & 0xFFFF0000) | this->phy_[index];
        }
        else if ((value & writes) != 0)
        {
            this->write_phy(index, static_cast<uint16_t>(value));
        }
        this->at(reg::phy_access) = result;
        if ((value & interrupts) != 0)
        {
            this->cause(cause_phy_access);
        }
    }

    void network_card::write_phy(const uint32_t index, const uint16_t value)
    {
        const auto mask = writable_phy[index];
        const auto was_down = (this->phy_[phy::control] & phy_powered_down) != 0;
        this->phy_[index] = static_cast<uint16_t>((this->phy_[index] & ~mask) | (value & mask));
        if (index != phy::control)
        {
            return;
        }

        this->phy_[phy::control] &= static_cast<uint16_t>(~(phy_reset | phy_restart));
        const auto restarts = (value & (phy_negotiates | phy_restart)) == (phy_negotiates | phy_restart);
        if (restarts || was_down || (value & (phy_reset | phy_powered_down)) != 0)
        {
            this->renegotiate();
        }
    }

    // The link goes, and comes again when the two ends have told each other what they can.
    void network_card::renegotiate()
    {
        const auto was_connected = this->is_connected();
        this->phy_[phy::status] &= static_cast<uint16_t>(~(phy_link | phy_negotiated));
        this->phy_[phy::special_status] = special_apart;
        this->link_at_.reset();
        if ((this->phy_[phy::control] & phy_powered_down) == 0)
        {
            this->link_at_ = this->machine_.now() + negotiation_time;
        }
        if (was_connected)
        {
            this->cause(cause_link);
        }
    }

    // --[ The registers ]-----------------------------------------------------------------------------------------------

    uint32_t network_card::read_window(const size_t window, const uint32_t offset, const size_t size)
    {
        const auto shift = (offset & 3) * 8;
        const auto whole = offset & ~3U;
        uint32_t value{};
        if (window == 0)
        {
            value = this->read_register(whole);
        }
        else if (whole == 0)
        {
            value = this->port_address_;
        }
        else if (whole == 4)
        {
            value = this->read_register(this->port_address_);
        }
        return static_cast<uint32_t>((value >> shift) & (~uint64_t{0} >> (64 - 8 * size)));
    }

    void network_card::write_window(const size_t window, const uint32_t offset, const size_t size, const uint32_t value)
    {
        // The registers are written whole.
        if (size != sizeof(uint32_t) || (offset & 3) != 0)
        {
            return;
        }
        if (window == 0)
        {
            this->write_register(offset, value);
        }
        else if (offset == 0)
        {
            this->port_address_ = value & (register_window - 4);
        }
        else if (offset == 4)
        {
            this->write_register(this->port_address_, value);
        }
    }

    uint32_t network_card::read_register(const uint32_t offset)
    {
        switch (offset)
        {
        case reg::control_again:
            return this->at(reg::control);
        case reg::status:
            return status_fixed | (this->is_connected() ? status_link : 0);
        case reg::serial_control:
            return this->serial_control_ | this->serial_output_ | serial_present |
                   ((this->serial_control_ & serial_request) != 0 ? serial_grant : 0);
        case reg::causes: {
            const auto causes = std::exchange(this->causes_, 0);
            this->update_interrupt(this->machine_.now());
            return causes;
        }
        case reg::mask_set:
            return this->causes_enabled_;
        default:
            break;
        }

        const auto value = this->at(offset);
        if (is_counter(offset))
        {
            this->at(offset) = 0;
            if (is_high_half(offset))
            {
                this->at(offset - 4) = 0;
            }
        }
        return value;
    }

    void network_card::write_register(const uint32_t offset, const uint32_t value)
    {
        switch (offset)
        {
        case reg::control:
        case reg::control_again:
            this->write_control(value);
            return;
        case reg::serial_control:
            this->write_serial_control(value);
            return;
        case reg::serial_read: {
            constexpr uint32_t start = 0x1;
            constexpr uint32_t done = 0x10;
            const auto index = (value >> 8) & 0xFF;
            this->at(offset) =
                (index << 8) | ((value & start) != 0 ? done | (uint32_t{this->settings_word(index % settings_words)} << 16) : 0);
            return;
        }
        case reg::phy_access:
            this->access_phy(value);
            return;
        case reg::causes:
            this->causes_ &= ~value;
            this->update_interrupt(this->machine_.now());
            return;
        case reg::causes_set:
            this->cause(value & all_causes);
            return;
        case reg::mask_set:
            this->causes_enabled_ |= value & all_causes;
            this->update_interrupt(this->machine_.now());
            return;
        case reg::mask_clear:
            this->causes_enabled_ &= ~value;
            this->update_interrupt(this->machine_.now());
            return;
        case reg::receive_control: {
            constexpr uint32_t receive_bits = 0x06DFB3FE;
            this->at(offset) = value & receive_bits;
            if ((value & receive_enabled) == 0)
            {
                this->received_.clear();
                this->received_bytes_ = 0;
            }
            this->work_soon();
            return;
        }
        case reg::transmit_control:
            this->at(offset) = value;
            this->work_soon();
            return;
        case reg::receive_tail:
        case reg::transmit_tail:
            this->at(offset) = value & 0xFFFF;
            this->work_soon();
            return;
        case reg::receive_delay: {
            // The highest bit ends the wait of what came.
            constexpr uint32_t now = 0x80000000;
            this->at(offset) = value & 0xFFFF;
            if ((value & now) != 0 && this->received_at_)
            {
                this->received_at_.reset();
                this->receive_deadline_.reset();
                this->cause(cause_received);
            }
            return;
        }
        case reg::wake_status:
            this->at(offset) &= ~value;
            return;
        default:
            break;
        }
        const auto mask = kept_bits(offset);
        this->at(offset) = (this->at(offset) & ~mask) | (value & mask);
    }

    void network_card::write_control(const uint32_t value)
    {
        if ((value & control_reset) != 0)
        {
            this->reset();
            return;
        }
        const auto was_connected = this->is_connected();
        this->at(reg::control) = value & ~control_phy_reset;
        if ((value & control_phy_reset) != 0)
        {
            this->phy_ = initial_phy;
            this->phy_[phy::special_status] = was_connected ? special_connected : special_apart;
            this->renegotiate();
        }
        else if (this->is_connected() != was_connected)
        {
            this->cause(cause_link);
        }
    }

    // --[ Interrupts and counters ]-------------------------------------------------------------------------------------

    void network_card::cause(const uint32_t causes)
    {
        this->causes_ |= causes;
        this->update_interrupt(this->machine_.now());
    }

    void network_card::update_interrupt(const uint64_t now)
    {
        const auto wanted = (this->causes_ & this->causes_enabled_) != 0;
        if (wanted && !this->interrupts_)
        {
            const auto pause = uint64_t{this->at(reg::throttle)} * throttle_unit;
            if (pause != 0 && now < this->last_interrupt_ + pause)
            {
                this->interrupt_at_ = this->last_interrupt_ + pause;
                return;
            }
            this->last_interrupt_ = now;
        }
        this->interrupt_at_.reset();
        if (wanted != this->interrupts_)
        {
            this->interrupts_ = wanted;
            this->machine_.set_interrupt(wanted);
        }
    }

    void network_card::count(const uint32_t offset, const uint64_t amount)
    {
        this->at(offset) = static_cast<uint32_t>(std::min<uint64_t>(this->at(offset) + amount, std::numeric_limits<uint32_t>::max()));
    }

    void network_card::count_octets(const uint32_t offset, const uint64_t amount)
    {
        const auto whole = (uint64_t{this->at(offset + 4)} << 32 | this->at(offset)) + amount;
        this->at(offset) = static_cast<uint32_t>(whole);
        this->at(offset + 4) = static_cast<uint32_t>(whole >> 32);
    }

    // Six counters: up to 64 bytes, 127, 255, 511, 1023, and beyond.
    void network_card::count_size(const uint32_t first, const size_t size)
    {
        uint32_t which{};
        for (size_t most = 64; which < 5 && size > most; most = most == 64 ? 127 : most * 2 + 1)
        {
            ++which;
        }
        this->count(first + which * 4);
    }

    void network_card::work_soon()
    {
        if (!this->work_at_)
        {
            this->work_at_ = this->machine_.now() + reaction_time;
        }
    }

    std::optional<uint64_t> network_card::next_event() const
    {
        auto next = this->lan_.next_frame();
        sooner(next, this->lan_.next_event());
        for (const auto& time : {this->work_at_, this->link_at_, this->received_at_, this->sent_at_, this->interrupt_at_})
        {
            sooner(next, time);
        }
        return next;
    }

    void network_card::service(const uint64_t now)
    {
        if (is_due(this->link_at_, now))
        {
            this->phy_[phy::status] |= phy_link | phy_negotiated;
            this->phy_[phy::special_status] = special_connected;
            if (this->is_connected())
            {
                this->cause(cause_link);
            }
        }
        if (const auto next = this->lan_.next_event(); next && *next <= now)
        {
            this->lan_.service(now);
        }
        while (this->lan_.next_frame() && *this->lan_.next_frame() <= now)
        {
            auto data = this->lan_.pop_frame();
            if (this->is_connected())
            {
                this->receive(std::move(data));
            }
        }
        if (is_due(this->work_at_, now))
        {
            this->transmit();
            this->hand_over_received();
        }
        if (is_due(this->received_at_, now))
        {
            this->receive_deadline_.reset();
            this->cause(cause_received);
        }
        if (is_due(this->sent_at_, now))
        {
            this->sent_deadline_.reset();
            this->cause(cause_sent);
        }
        if (is_due(this->interrupt_at_, now))
        {
            this->update_interrupt(now);
        }
    }

    // --[ Sending ]-------------------------------------------------------------------------------------------------------

    void network_card::transmit()
    {
        const auto ring = (uint64_t{this->at(reg::transmit_ring_high)} << 32) | this->at(reg::transmit_ring);
        const auto count = this->at(reg::transmit_length) / descriptor_size;
        auto& head = this->at(reg::transmit_head);
        const auto& tail = this->at(reg::transmit_tail);
        if ((this->at(reg::transmit_control) & transmit_enabled) == 0 || head == tail || head >= count || tail >= count)
        {
            return;
        }

        while (head != tail)
        {
            const auto place = ring + uint64_t{head} * descriptor_size;
            std::array<uint32_t, 4> descriptor{};
            const std::span<uint8_t> bytes{reinterpret_cast<uint8_t*>(descriptor.data()), descriptor_size};
            if (!this->machine_.read_memory(place, bytes))
            {
                this->machine_.log("the network card cannot read the descriptor of a packet to send");
                return;
            }

            const auto command = descriptor[2];
            this->take_descriptor(descriptor);
            head = (head + 1) % count;
            if ((command & command_report) == 0)
            {
                continue;
            }
            constexpr uint32_t done = 0x1;
            descriptor[3] |= done;
            if (!this->machine_.write_memory(place + 12, bytes.subspan(12)))
            {
                return;
            }
            const auto delay = this->at(reg::transmit_delay) * delay_unit;
            if ((command & command_delay) == 0 || delay == 0)
            {
                this->cause(cause_sent);
                continue;
            }
            const auto now = this->machine_.now();
            const auto most = this->at(reg::transmit_delay_most) * delay_unit;
            if (!this->sent_deadline_ && most != 0)
            {
                this->sent_deadline_ = now + most;
            }
            this->sent_at_ = std::min(now + delay, this->sent_deadline_.value_or(now + delay));
        }
        this->cause(cause_queue_empty);
    }

    void network_card::take_descriptor(std::array<uint32_t, 4>& descriptor)
    {
        const auto command = descriptor[2];
        const auto is_extended = (command & command_extended) != 0;
        const auto type = is_extended ? (command >> 20) & 0xF : 1;
        if (is_extended && type == 0)
        {
            this->offloads_[(command & command_segments) != 0 ? 1 : 0] =
                offload{.header = descriptor[0], .segment = descriptor[1], .command = command, .lengths = descriptor[3]};
            return;
        }
        if (type != 1)
        {
            return;
        }

        if (this->packet_.empty())
        {
            this->packet_options_ = descriptor[3];
        }
        const auto source = (uint64_t{descriptor[1]} << 32) | descriptor[0];
        const auto length = static_cast<size_t>(command & (is_extended ? 0xFFFFF : 0xFFFF));
        const auto before = this->packet_.size();
        if (length != 0 && source != 0 && before + length <= largest_packet)
        {
            this->packet_.resize(before + length);
            if (!this->machine_.read_memory(source, std::span{this->packet_}.subspan(before)))
            {
                this->machine_.log("the network card cannot read a packet to send");
                std::fill(this->packet_.begin() + static_cast<std::ptrdiff_t>(before), this->packet_.end(), uint8_t{0});
            }
        }
        if ((command & command_end) != 0)
        {
            this->finish_packet(descriptor);
            this->packet_.clear();
        }
    }

    void network_card::finish_packet(const std::array<uint32_t, 4>& descriptor)
    {
        const auto command = descriptor[2];
        const auto options = this->packet_options_;
        auto& data = this->packet_;
        if ((command & command_vlan) != 0 && (this->at(reg::control) & control_vlan) != 0 && data.size() >= ethernet_header)
        {
            const auto type = this->at(reg::vlan_type);
            const auto tag = descriptor[3] >> 16;
            const std::array<uint8_t, vlan_tag> bytes{static_cast<uint8_t>(type >> 8), static_cast<uint8_t>(type),
                                                      static_cast<uint8_t>(tag >> 8), static_cast<uint8_t>(tag)};
            data.insert(data.begin() + 12, bytes.begin(), bytes.end());
        }

        if ((command & command_extended) == 0)
        {
            if ((command & command_sum) != 0)
            {
                insert_sum(data, (descriptor[3] >> 8) & 0xFF, (command >> 16) & 0xFF, 0);
            }
        }
        else if ((command & command_segments) != 0)
        {
            this->send_segments(this->offloads_[1], (options & option_segment_sum) != 0);
            return;
        }
        else
        {
            const auto& how = this->offloads_[0];
            if ((options & option_segment_sum) != 0)
            {
                insert_sum(data, how.segment & 0xFF, (how.segment >> 8) & 0xFF, how.segment >> 16);
            }
            if ((options & option_ip_sum) != 0)
            {
                insert_sum(data, how.header & 0xFF, (how.header >> 8) & 0xFF, how.header >> 16);
            }
        }
        if ((command & command_crc) == 0 && data.size() > crc_size)
        {
            data.resize(data.size() - crc_size);
        }
        this->send(std::move(data));
    }

    // One packet of many segments: each has the header in front, with its own length, number and sums.
    void network_card::send_segments(const offload& how, const bool sums)
    {
        const std::span<const uint8_t> whole{this->packet_};
        const auto header = std::min<size_t>((how.lengths >> 8) & 0xFF, whole.size());
        const auto most = size_t{how.lengths >> 16};
        const auto network = how.header & 0xFF;
        const auto transport = how.segment & 0xFF;
        if (most == 0 || header == 0)
        {
            this->machine_.log("the network card was given a packet to divide without a size for its segments");
            return;
        }

        const auto data = whole.subspan(header);
        const auto identification = get16(whole, network + 4);
        const auto sequence = get32(whole, transport + 4);
        uint32_t index{};
        for (size_t sent = 0; sent < data.size() || index == 0; ++index)
        {
            const auto part = data.subspan(sent, std::min(most, data.size() - sent));
            const auto is_last = sent + part.size() == data.size();
            frame segment(whole.begin(), whole.begin() + static_cast<std::ptrdiff_t>(header));
            segment.insert(segment.end(), part.begin(), part.end());
            const auto below = segment.size() - std::min<size_t>(network, segment.size());
            const auto above = segment.size() - std::min<size_t>(transport, segment.size());
            if ((how.command & context_ipv4) != 0)
            {
                set16(segment, network + 2, static_cast<uint32_t>(below));
                set16(segment, network + 4, identification + index);
            }
            else
            {
                constexpr size_t fixed_header = 40;
                set16(segment, network + 4, static_cast<uint32_t>(below - std::min(below, fixed_header)));
            }
            if ((how.command & context_tcp) != 0)
            {
                constexpr uint8_t ends_and_pushes = 0x09;
                set32(segment, transport + 4, sequence + static_cast<uint32_t>(sent));
                if (!is_last && transport + size_t{13} < segment.size())
                {
                    segment[transport + size_t{13}] &= static_cast<uint8_t>(~ends_and_pushes);
                }
            }
            else
            {
                set16(segment, transport + 4, static_cast<uint32_t>(above));
            }
            if (sums)
            {
                // What the field has in it is the sum of the addresses and the protocol, without the length.
                const auto field = (how.segment >> 8) & 0xFF;
                set16(segment, field, folded(uint64_t{get16(segment, field)} + above));
                insert_sum(segment, transport, field, how.segment >> 16);
            }
            if ((this->packet_options_ & option_ip_sum) != 0)
            {
                insert_sum(segment, network, (how.header >> 8) & 0xFF, how.header >> 16);
            }
            this->send(std::move(segment));
            sent += part.size();
        }
        this->count(counter::segmented);
    }

    void network_card::send(frame data)
    {
        if (data.size() < ethernet_header)
        {
            return;
        }
        if ((this->at(reg::transmit_control) & transmit_pads) != 0 && data.size() < smallest_frame)
        {
            data.resize(smallest_frame);
        }

        const auto octets = data.size() + crc_size;
        this->count(counter::sent);
        this->count(counter::sent_good);
        this->count_octets(counter::sent_octets, octets);
        this->count_octets(counter::sent_good_octets, octets);
        this->count_size(counter::sent_by_size, octets);
        if (is_broadcast(data))
        {
            this->count(counter::sent_broadcast);
        }
        else if ((data[0] & 1) != 0)
        {
            this->count(counter::sent_multicast);
        }

        if ((this->at(reg::receive_control) & receive_loopback) == receive_loopback || (this->phy_[phy::control] & phy_loopback) != 0)
        {
            this->receive(std::move(data));
        }
        else if (this->is_connected())
        {
            this->lan_.take(data, this->machine_.now());
        }
    }

    // --[ Receiving ]-----------------------------------------------------------------------------------------------------

    // Whether a frame is for this card, and then whether only the table of hashes says so.
    std::optional<bool> network_card::admits(const std::span<const uint8_t> data) const
    {
        const auto control = this->at(reg::receive_control);
        const auto type = get16(data, 12);
        if ((control & receive_vlan_filter) != 0 && type == this->at(reg::vlan_type) && data.size() >= ethernet_header + 2)
        {
            const auto network = get16(data, 14) & 0xFFF;
            if (((this->at(reg::vlan_table + static_cast<uint32_t>(network >> 5) * 4) >> (network & 0x1F)) & 1) == 0)
            {
                return std::nullopt;
            }
        }

        const auto is_for_many = (data[0] & 1) != 0;
        if ((is_for_many && (control & receive_all_multicast) != 0) || (!is_for_many && (control & receive_all_single) != 0) ||
            (is_broadcast(data) && (control & receive_broadcast) != 0))
        {
            return false;
        }
        for (uint32_t i = 0; i < 16; ++i)
        {
            constexpr uint32_t valid = 0x80000000;
            const auto high = this->at(reg::addresses + i * 8 + 4);
            const auto low = this->at(reg::addresses + i * 8);
            const std::array<uint8_t, 6> own{static_cast<uint8_t>(low),       static_cast<uint8_t>(low >> 8),
                                             static_cast<uint8_t>(low >> 16), static_cast<uint8_t>(low >> 24),
                                             static_cast<uint8_t>(high),      static_cast<uint8_t>(high >> 8)};
            if ((high & valid) != 0 && std::ranges::equal(own, data.first(own.size())))
            {
                return false;
            }
        }
        if (is_for_many)
        {
            // Twelve bits of the last two bytes of the address, from the place the control register says.
            constexpr std::array<uint32_t, 4> shifts{4, 3, 2, 0};
            const auto last = (uint32_t{data[5]} << 8) | data[4];
            const auto hash = (last >> shifts[(control >> 12) & 3]) & 0xFFF;
            if (((this->at(reg::multicast_table + (hash >> 5) * 4) >> (hash & 0x1F)) & 1) != 0)
            {
                return true;
            }
        }
        return std::nullopt;
    }

    void network_card::receive(frame data)
    {
        const auto control = this->at(reg::receive_control);
        if ((control & receive_enabled) == 0 || data.size() < ethernet_header)
        {
            return;
        }
        const auto octets = data.size() + crc_size;
        this->count(counter::received);
        this->count_octets(counter::received_octets, octets);
        const auto inexact = this->admits(data);
        if (!inexact)
        {
            return;
        }
        if (octets > largest_frame + vlan_tag && (control & receive_long) == 0)
        {
            this->count(counter::too_long);
            return;
        }

        // The part of the packet memory that is for what comes in, in KiB.
        const auto room = uint64_t{this->at(reg::buffer_split) & 0xFFFF} * 1024;
        if (this->received_bytes_ + octets > room)
        {
            this->count(counter::missed);
            this->cause(cause_overrun);
            return;
        }

        this->count(counter::received_good);
        this->count_octets(counter::received_good_octets, octets);
        this->count_size(counter::received_by_size, octets);
        if (is_broadcast(data))
        {
            this->count(counter::received_broadcast);
        }
        else if ((data[0] & 1) != 0)
        {
            this->count(counter::received_multicast);
        }
        this->received_bytes_ += octets;
        this->received_.emplace_back(*inexact, std::move(data));
        const auto waiting = this->received_.size();
        this->hand_over_received();
        if (this->received_.size() == waiting)
        {
            this->count(counter::without_descriptors);
        }
    }

    // The status and the errors of a frame's checksums, as far as the card was told to look at them.
    std::pair<uint8_t, uint8_t> network_card::judge(const std::span<const uint8_t> data) const
    {
        constexpr uint16_t type_ipv4 = 0x0800;
        constexpr uint16_t in_pieces = 0x3FFF;
        constexpr uint8_t tcp = 6;
        constexpr uint8_t udp = 17;
        const auto wanted = this->at(reg::receive_sums);
        const auto packet = data.subspan(ethernet_header);
        const auto header = packet.empty() ? size_t{0} : static_cast<size_t>(packet[0] & 0xF) * 4;
        const auto length = size_t{get16(packet, 2)};
        if (get16(data, 12) != type_ipv4 || header < 20 || length < header || length > packet.size())
        {
            return {received_no_sums, uint8_t{0}};
        }

        uint8_t status{};
        uint8_t errors{};
        if ((wanted & sums_of_ip) != 0)
        {
            status |= received_ip_sum;
            errors |= folded(sum_of(packet.first(header))) == 0xFFFF ? uint8_t{0} : error_ip_sum;
        }
        const auto protocol = packet[9];
        const auto segment = packet.subspan(header, length - header);
        const auto has_sum = protocol == tcp || (protocol == udp && get16(segment, 6) != 0);
        if ((wanted & sums_of_segments) != 0 && has_sum && (get16(packet, 6) & in_pieces) == 0)
        {
            status |= received_segment_sum;
            const auto sum = sum_of(packet.subspan(12, 8)) + protocol + segment.size() + sum_of(segment);
            errors |= folded(sum) == 0xFFFF ? uint8_t{0} : error_segment_sum;
        }
        return {status == 0 ? received_no_sums : status, errors};
    }

    void network_card::hand_over_received()
    {
        const auto control = this->at(reg::receive_control);
        const auto ring = (uint64_t{this->at(reg::receive_ring_high)} << 32) | this->at(reg::receive_ring);
        const auto count = this->at(reg::receive_length) / descriptor_size;
        auto& head = this->at(reg::receive_head);
        const auto& tail = this->at(reg::receive_tail);
        if ((control & receive_enabled) == 0 || head >= count || tail >= count)
        {
            return;
        }

        const auto room = size_t{(control & receive_times_16) != 0 ? 32768U : 2048U} >> ((control >> 16) & 3);
        uint32_t causes{};
        while (!this->received_.empty() && head != tail)
        {
            auto& [inexact, data] = this->received_.front();
            const auto octets = data.size() + crc_size;
            const auto has_tag = (this->at(reg::control) & control_vlan) != 0 && get16(data, 12) == this->at(reg::vlan_type) &&
                                 data.size() >= ethernet_header + vlan_tag;
            const auto strips_crc = (control & receive_strips_crc) != 0;
            const auto size = data.size() - (has_tag ? vlan_tag : 0) + (strips_crc ? 0 : crc_size);
            const auto free = (tail + count - head) % count;
            if (free * uint64_t{room} < size)
            {
                break;
            }

            const auto [status, errors] = this->judge(data);
            const auto start = std::min<size_t>(this->at(reg::receive_sums) & 0xFF, data.size());
            const auto sum = folded(sum_of(std::span{data}.subspan(start)));
            const auto tag = has_tag ? get16(data, 14) : uint16_t{0};
            const auto crc = crc_of(data);
            if (has_tag)
            {
                data.erase(data.begin() + 12, data.begin() + 12 + static_cast<std::ptrdiff_t>(vlan_tag));
            }
            if (!strips_crc)
            {
                for (size_t i = 0; i < crc_size; ++i)
                {
                    data.push_back(static_cast<uint8_t>(crc >> (8 * i)));
                }
            }

            for (size_t written = 0; written < data.size();)
            {
                const auto place = ring + uint64_t{head} * descriptor_size;
                std::array<uint8_t, descriptor_size> descriptor{};
                uint64_t buffer{};
                const auto part = std::span<const uint8_t>{data}.subspan(written, std::min(room, data.size() - written));
                written += part.size();
                if (!this->machine_.read_memory(place, descriptor))
                {
                    this->machine_.log("the network card cannot read the descriptor for a packet that came");
                    break;
                }
                std::memcpy(&buffer, descriptor.data(), sizeof(buffer));
                if (!this->machine_.write_memory(buffer, part))
                {
                    this->machine_.log("the network card cannot write a packet that came");
                }

                const auto is_last = written == data.size();
                const auto length = static_cast<uint16_t>(part.size());
                const auto network_sum = static_cast<uint16_t>((sum >> 8) | (sum << 8));
                std::memcpy(descriptor.data() + 8, &length, sizeof(length));
                std::memcpy(descriptor.data() + 10, &network_sum, sizeof(network_sum));
                descriptor[12] = static_cast<uint8_t>(received_done | (inexact ? received_inexact : 0));
                descriptor[13] = 0;
                if (is_last)
                {
                    descriptor[12] |= static_cast<uint8_t>(received_end | status | (has_tag ? received_vlan : 0));
                    descriptor[13] = errors;
                }
                std::memcpy(descriptor.data() + 14, &tag, sizeof(tag));
                (void)this->machine_.write_memory(place + 8, std::span<const uint8_t>{descriptor}.subspan(8));
                head = (head + 1) % count;
            }

            causes |= cause_received;
            causes |= octets <= this->at(reg::small_packet) ? cause_small_packet : 0;
            this->received_bytes_ -= octets;
            this->received_.pop_front();
        }
        if (causes == 0)
        {
            return;
        }

        // Few are left when it is a half of the ring, a quarter or an eighth.
        const auto left = (tail + count - head) % count;
        causes |= left <= (count >> (((control >> 8) & 3) + 1)) ? cause_few_descriptors : 0;
        const auto delay = this->at(reg::receive_delay) * delay_unit;
        if (delay != 0)
        {
            const auto now = this->machine_.now();
            const auto most = this->at(reg::receive_delay_most) * delay_unit;
            if (!this->receive_deadline_ && most != 0)
            {
                this->receive_deadline_ = now + most;
            }
            this->received_at_ = std::min(now + delay, this->receive_deadline_.value_or(now + delay));
            causes &= ~cause_received;
        }
        if (causes != 0)
        {
            this->cause(causes);
        }
    }

    // --[ What the card remembers ]---------------------------------------------------------------------------------------

    template <typename Card>
    auto network_card::parts(Card& card)
    {
        return std::tie(card.registers_, card.phy_, card.port_address_, card.causes_, card.causes_enabled_, card.serial_control_,
                        card.serial_input_, card.serial_bits_, card.serial_output_, card.work_at_, card.link_at_, card.received_at_,
                        card.receive_deadline_, card.sent_at_, card.sent_deadline_, card.interrupt_at_, card.last_interrupt_,
                        card.interrupts_, card.packet_, card.packet_options_, card.offloads_, card.received_, card.received_bytes_);
    }

    void network_card::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, parts(*this));
        this->lan_.serialize(buffer);
    }

    void network_card::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = parts(*this);
        uefi::archive::read(buffer, members);
        this->lan_.deserialize(buffer);
    }
}
