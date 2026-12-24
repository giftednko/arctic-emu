#include "../uefi_internal.hpp"
#include "uefi_network_card.hpp"
#include "uefi_network_registers.hpp"

#include <algorithm>
#include <ranges>

// The firmware's driver of the network card, and the protocol a program sends and receives frames by (UEFI 2.10, 24.1).
// It has the card only by its registers and by rings of descriptors in the machine's memory, so that whoever looks at
// the card sees what a driver has made of it.

namespace sogen
{
    namespace
    {
        namespace snp = uefi::simple_network;
        namespace card = uefi::ethernet;
        namespace reg = uefi::ethernet::reg;
        namespace counter = uefi::ethernet::counter;

        // As many of each as a whole number of 128 bytes has, which is what the card counts a ring's length in.
        constexpr uint32_t descriptors_received = 32;
        constexpr uint32_t descriptors_sent = 16;
        constexpr uint64_t received_buffer = 2048;
        constexpr uint64_t own_buffer = 2048;
        constexpr uint64_t received_ring_at = 0;
        constexpr uint64_t sent_ring_at = uint64_t{descriptors_received} * card::descriptor_size;
        constexpr uint64_t buffers_at = uefi::page_size;

        // For the frames the firmware's own protocols send, one for each descriptor.
        constexpr uint64_t own_buffers_at = buffers_at + descriptors_received * received_buffer;
        constexpr uint64_t memory_pages = (own_buffers_at + descriptors_sent * own_buffer) / uefi::page_size;

        constexpr size_t address_size = 6;
        constexpr uint32_t largest_payload = 1500;
        constexpr uint32_t settings_size = 128;
        constexpr uint32_t settings_word = 2;
        constexpr uint32_t no_answer = 0xFFFFFFFF;

        struct descriptor
        {
            uint64_t buffer{};
            uint16_t length{};
            uint16_t sum{};
            uint8_t status{};
            uint8_t errors{};
            uint16_t tag{};
        };

        static_assert(sizeof(descriptor) == card::descriptor_size);

        bool is_for_many(const std::span<const uint8_t> address)
        {
            return (address[0] & 1) != 0;
        }

        bool is_broadcast(const std::span<const uint8_t> address)
        {
            return std::ranges::all_of(address.first(address_size), [](const uint8_t byte) { return byte == 0xFF; });
        }

        uint32_t low_half(const std::span<const uint8_t> address)
        {
            return uint32_t{address[0]} | uint32_t{address[1]} << 8 | uint32_t{address[2]} << 16
                | uint32_t{address[3]} << 24;
        }

        uint32_t high_half(const std::span<const uint8_t> address)
        {
            return uint32_t{address[4]} | uint32_t{address[5]} << 8;
        }
    }

    // --[ The card
    // ]----------------------------------------------------------------------------------------------------

    uefi_device* uefi_emulator::impl::driven_card() const
    {
        const auto found = std::ranges::find_if(this->pci_devices, [](const pci_device& entry) {
            return entry.identity.device == network_card::pci_device;
        });

        return found != this->pci_devices.end() && found->windows.front() ? found->device : nullptr;
    }

    uint32_t uefi_emulator::impl::read_card(const uint32_t offset) const
    {
        auto* device = this->driven_card();
        return device != nullptr ? device->read_window(0, offset, sizeof(uint32_t)) : no_answer;
    }

    void uefi_emulator::impl::write_card(const uint32_t offset, const uint32_t value) const
    {
        if (auto* device = this->driven_card())
        {
            device->write_window(0, offset, sizeof(uint32_t), value);
        }
    }

    // The card forgets its counters with a reset and with their reading: the driver keeps the sums.
    void uefi_emulator::impl::collect_card_counters()
    {
        const auto count = [this](const snp::statistic what, const uint32_t offset) {
            const auto amount = this->read_card(offset);
            this->packet_driver.statistics[what] += amount;

            return uint64_t{amount};
        };

        const auto octets = [this](const snp::statistic what, const uint32_t offset) {
            const uint64_t low = this->read_card(offset);
            this->packet_driver.statistics[what] += low | uint64_t{this->read_card(offset + sizeof(uint32_t))} << 32;
        };

        if (this->read_card(reg::status) == no_answer)
        {
            return;
        }

        count(snp::received_total, counter::received);

        const auto good = count(snp::received_good, counter::received_good);

        count(snp::received_oversize, counter::too_long);
        count(snp::received_dropped, counter::missed);

        const auto to_all = count(snp::received_broadcast, counter::received_broadcast);
        const auto to_many = count(snp::received_multicast, counter::received_multicast);

        this->packet_driver.statistics[snp::received_unicast] += good - to_all - to_many;
        octets(snp::received_bytes, counter::received_octets);
        count(snp::sent_total, counter::sent);

        const auto went = count(snp::sent_good, counter::sent_good);
        const auto went_to_all = count(snp::sent_broadcast, counter::sent_broadcast);
        const auto went_to_many = count(snp::sent_multicast, counter::sent_multicast);

        this->packet_driver.statistics[snp::sent_unicast] += went - went_to_all - went_to_many;
        octets(snp::sent_bytes, counter::sent_octets);
    }

    // The card begins anew, with empty rings and as its mode says it is to filter.
    void uefi_emulator::impl::start_card()
    {
        this->collect_card_counters();
        this->write_card(reg::control, this->read_card(reg::control) | card::control_reset);
        this->write_card(reg::mask_clear, no_answer);
        (void)this->read_card(reg::causes);

        auto& driver = this->packet_driver;
        driver.next_received = 0;
        driver.next_sent = 0;
        driver.next_recycled = 0;
        driver.interrupts = 0;

        for (uint32_t i = 0; i < descriptors_received; ++i)
        {
            this->write(
                driver.memory + received_ring_at + uint64_t{i} * sizeof(descriptor),
                descriptor{.buffer = driver.memory + buffers_at + i * received_buffer}
            );
        }

        for (uint32_t i = 0; i < descriptors_sent; ++i)
        {
            this->write(driver.memory + sent_ring_at + uint64_t{i} * sizeof(descriptor), descriptor{});
        }

        const auto place_ring = [&](const uint32_t first, const uint64_t address, const uint32_t count) {
            this->write_card(first, static_cast<uint32_t>(address));

            this->write_card(
                first + (reg::receive_ring_high - reg::receive_ring), static_cast<uint32_t>(address >> 32)
            );

            this->write_card(first + (reg::receive_length - reg::receive_ring), count * card::descriptor_size);
            this->write_card(first + (reg::receive_head - reg::receive_ring), 0);
        };

        place_ring(reg::receive_ring, driver.memory + received_ring_at, descriptors_received);
        this->write_card(reg::receive_tail, descriptors_received - 1);
        place_ring(reg::transmit_ring, driver.memory + sent_ring_at, descriptors_sent);
        this->write_card(reg::transmit_tail, 0);
        this->write_card(reg::transmit_control, card::transmit_enabled | card::transmit_pads);
        this->filter_received();
    }

    void uefi_emulator::impl::filter_received()
    {
        const auto mode = this->read<snp::mode_data>(this->packet_driver.mode);

        const auto wanted = [&mode](const uint32_t filters) {
            return (mode.receive_filter_setting & filters) != 0;
        };

        constexpr uint32_t table_words = (reg::addresses - reg::multicast_table) / sizeof(uint32_t);

        std::array<uint32_t, table_words> table{};

        const auto count = wanted(snp::receive_multicast)
            ? std::min<size_t>(mode.multicast_count, mode.multicast.size())
            : 0;

        for (const auto& address : mode.multicast | std::views::take(count))
        {
            const auto hash = (uint32_t{address[5]} << 8 | address[4]) >> 4;
            table[hash >> 5] |= uint32_t{1} << (hash & 0x1F);
        }

        for (uint32_t i = 0; i < table_words; ++i)
        {
            this->write_card(reg::multicast_table + i * 4, table[i]);
        }

        constexpr uint32_t valid = 0x80000000;

        this->write_card(reg::addresses, low_half(mode.current));
        this->write_card(reg::addresses + 4, high_half(mode.current) | (wanted(snp::receive_unicast) ? valid : 0));

        const auto all = wanted(snp::receive_promiscuous);
        uint32_t control = card::receive_enabled | card::receive_strips_crc;

        control |= all ? card::receive_all_single : 0;
        control |= all || wanted(snp::receive_promiscuous_multicast) ? card::receive_all_multicast : 0;
        control |= all || wanted(snp::receive_broadcast) ? card::receive_broadcast : 0;

        this->write_card(reg::receive_control, control);
    }

    void uefi_emulator::impl::stop_network()
    {
        if (this->packet_driver.memory == 0)
        {
            return;
        }

        this->collect_card_counters();

        this->write_card(reg::receive_control, 0);
        this->write_card(reg::transmit_control, 0);
        this->write_card(reg::mask_clear, no_answer);

        (void)this->read_card(reg::causes);
        this->packet_driver.memory = 0;
        this->network_due = 0;
    }

    // --[ The interface
    // ]-----------------------------------------------------------------------------------------------

    void uefi_emulator::impl::change_network_mode(const std::function<void(snp::mode_data&)>& change)
    {
        auto now = this->read<snp::mode_data>(this->packet_driver.mode);
        change(now);
        this->write(this->packet_driver.mode, now);
    }

    uefi::status uefi_emulator::impl::start_interface()
    {
        if (this->read<uint32_t>(this->packet_driver.mode) != snp::stopped)
        {
            return uefi::already_started;
        }

        this->change_network_mode([](snp::mode_data& now) {
            now.state = snp::started;
            now.receive_filter_setting = 0;
            now.multicast_count = 0;
            now.multicast = {};
        });

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::stop_interface()
    {
        if (this->read<uint32_t>(this->packet_driver.mode) != snp::started)
        {
            return uefi::device_error;
        }

        this->change_network_mode([](snp::mode_data& now) { now.state = snp::stopped; });

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::initialize_interface()
    {
        if (this->read<uint32_t>(this->packet_driver.mode) != snp::started)
        {
            return uefi::device_error;
        }

        const auto rings = this->allocate_pages(uefi::boot_services_data, memory_pages);

        if (rings == 0)
        {
            return uefi::out_of_resources;
        }

        this->packet_driver.memory = rings;
        this->start_card();

        const auto is_connected = (this->read_card(reg::status) & card::status_link) != 0;

        this->change_network_mode([is_connected](snp::mode_data& now) {
            now.state = snp::initialized;
            now.media_present = is_connected ? 1 : 0;
        });

        return uefi::success;
    }

    void uefi_emulator::impl::shut_interface()
    {
        const auto rings = this->packet_driver.memory;

        this->stop_network();
        this->free_pages(rings, memory_pages);

        this->change_network_mode([](snp::mode_data& now) {
            now.state = snp::started;
            now.receive_filter_setting = 0;
            now.multicast_count = 0;
            now.multicast = {};
            now.current = now.permanent;
        });
    }

    // --[ What came
    // ]---------------------------------------------------------------------------------------------------

    std::optional<uint64_t> uefi_emulator::impl::find_packet()
    {
        auto& driver = this->packet_driver;

        if (driver.memory == 0)
        {
            return std::nullopt;
        }

        const auto mode = this->read<snp::mode_data>(driver.mode);

        const auto is_wanted = [&](const descriptor& entry) {
            if ((entry.status & card::received_end) == 0 || entry.errors != 0)
            {
                return false;
            }

            // The card knows the addresses of groups by a few of their bits only.
            const auto to = this->read<std::array<uint8_t, address_size>>(entry.buffer);
            const auto count = std::min<size_t>(mode.multicast_count, mode.multicast.size());

            return (entry.status & card::received_inexact) == 0 || !is_for_many(to) || is_broadcast(to)
                || (mode.receive_filter_setting & (snp::receive_promiscuous | snp::receive_promiscuous_multicast)) != 0
                || std::ranges::any_of(mode.multicast | std::views::take(count), [&](const auto& address) {
                       return std::equal(to.begin(), to.end(), address.begin());
                   });
        };

        for (uint32_t i = 0; i < descriptors_received; ++i)
        {
            const auto place = driver.memory + received_ring_at + uint64_t{driver.next_received} * sizeof(descriptor);
            const auto entry = this->read<descriptor>(place);

            if ((entry.status & card::received_done) == 0)
            {
                return std::nullopt;
            }

            if (is_wanted(entry))
            {
                return place;
            }

            this->return_packet();
        }

        return std::nullopt;
    }

    void uefi_emulator::impl::return_packet()
    {
        auto& driver = this->packet_driver;
        const auto index = std::exchange(driver.next_received, (driver.next_received + 1) % descriptors_received);

        this->write(
            driver.memory + received_ring_at + uint64_t{index} * sizeof(descriptor),
            descriptor{.buffer = driver.memory + buffers_at + index * received_buffer}
        );

        this->write_card(reg::receive_tail, index);
    }

    void uefi_emulator::impl::look_for_packets()
    {
        const auto event = this->events.find(this->packet_driver.packet_event);

        if (event != this->events.end())
        {
            event->second.signaled = this->find_packet().has_value();
        }
    }

    std::optional<uint64_t> uefi_emulator::impl::next_packet_event(const std::span<const awaited> waited) const
    {
        constexpr uint64_t clock_unit = 100;
        const auto* device = this->driven_card();

        if (device == nullptr || this->packet_driver.memory == 0
            || std::ranges::find(waited, this->packet_driver.packet_event, &awaited::event) == waited.end())
        {
            return std::nullopt;
        }

        const auto next = device->next_event();

        return next ? std::optional{std::max(*next, this->machine_time() + clock_unit)} : std::nullopt;
    }

    // --[ The firmware's own frames
    // ]-----------------------------------------------------------------------------------

    void uefi_emulator::impl::take_back_own_buffers()
    {
        auto& driver = this->packet_driver;

        while (driver.next_recycled != driver.next_sent)
        {
            const auto entry = this->read<descriptor>(
                driver.memory + sent_ring_at + uint64_t{driver.next_recycled} * sizeof(descriptor)
            );

            const auto is_own = entry.buffer >= driver.memory + own_buffers_at
                && entry.buffer < driver.memory + memory_pages * uefi::page_size;

            if (!is_own || (entry.status & card::sent_done) == 0)
            {
                return;
            }

            driver.next_recycled = (driver.next_recycled + 1) % descriptors_sent;
        }
    }

    bool uefi_emulator::impl::send_own_frame(const std::span<const uint8_t> frame)
    {
        this->take_back_own_buffers();

        auto& driver = this->packet_driver;

        if ((driver.next_sent + 1) % descriptors_sent == driver.next_recycled)
        {
            return false;
        }

        const auto buffer = driver.memory + own_buffers_at + driver.next_sent * own_buffer;
        this->write_memory(buffer, frame.data(), frame.size());
        this->hand_to_card(buffer, frame.size());

        return true;
    }

    std::optional<std::vector<uint8_t>> uefi_emulator::impl::take_own_frame()
    {
        const auto place = this->find_packet();

        if (!place)
        {
            return std::nullopt;
        }

        const auto entry = this->read<descriptor>(*place);
        std::vector<uint8_t> frame(entry.length);

        this->emu.read_memory(entry.buffer, frame.data(), frame.size());
        this->return_packet();

        return frame;
    }

    std::optional<snp::hardware_address> uefi_emulator::impl::card_of_group(const bool ipv6, const uint64_t place) const
    {
        std::array<uint8_t, 16> group{};

        if (place != 0)
        {
            this->read_memory(place, group.data(), ipv6 ? group.size() : 4);
        }

        if (ipv6 ? group[0] != 0xFF : (group[0] & 0xF0) != 0xE0)
        {
            return std::nullopt;
        }

        return ipv6
            ? snp::hardware_address{0x33, 0x33, group[12], group[13], group[14], group[15]}
            : snp::hardware_address{0x01, 0x00, 0x5E, static_cast<uint8_t>(group[1] & 0x7F), group[2], group[3]};
    }

    // --[ The protocol
    // ]------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::hand_to_card(const uint64_t buffer, const uint64_t size)
    {
        auto& driver = this->packet_driver;

        const std::array<uint32_t, 4> entry{
            static_cast<uint32_t>(buffer),
            static_cast<uint32_t>(buffer >> 32),
            static_cast<uint32_t>(size) | card::command_end | card::command_crc | card::command_report,
            0,
        };

        this->write(driver.memory + sent_ring_at + uint64_t{driver.next_sent} * sizeof(descriptor), entry);
        driver.next_sent = (driver.next_sent + 1) % descriptors_sent;
        this->write_card(reg::transmit_tail, driver.next_sent);
    }

    uefi::status uefi_emulator::impl::send_packet(const call& c)
    {
        const auto header_size = c.arg(1);
        const auto size = c.arg(2);
        const auto buffer = c.arg(3);

        if (buffer == 0)
        {
            return uefi::invalid_parameter;
        }

        if (size < card::ethernet_header)
        {
            return uefi::buffer_too_small;
        }

        if (size > card::ethernet_header + largest_payload
            || (header_size != 0 && (header_size != card::ethernet_header || c.arg(5) == 0 || c.arg(6) == 0)))
        {
            return uefi::invalid_parameter;
        }

        auto& driver = this->packet_driver;

        if ((driver.next_sent + 1) % descriptors_sent == driver.next_recycled)
        {
            return uefi::not_ready;
        }

        if (header_size != 0)
        {
            const auto from = c.arg(4) != 0 ? c.arg(4) : driver.mode + offsetof(snp::mode_data, current);
            const auto type = this->read<uint16_t>(c.arg(6));

            this->write(buffer, this->read<std::array<uint8_t, address_size>>(c.arg(5)));
            this->write(buffer + address_size, this->read<std::array<uint8_t, address_size>>(from));
            this->write(buffer + 2 * address_size, static_cast<uint16_t>(type >> 8 | type << 8));
        }

        this->hand_to_card(buffer, size);

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::receive_packet(const call& c)
    {
        const auto size_place = c.arg(2);
        const auto buffer = c.arg(3);

        if (size_place == 0 || buffer == 0)
        {
            return uefi::invalid_parameter;
        }

        const auto place = this->find_packet();

        if (!place)
        {
            return uefi::not_ready;
        }

        const auto entry = this->read<descriptor>(*place);
        const auto room = this->read<uint64_t>(size_place);

        this->write<uint64_t>(size_place, entry.length);

        if (room < entry.length)
        {
            return uefi::buffer_too_small;
        }

        std::vector<uint8_t> data(entry.length);
        this->emu.read_memory(entry.buffer, data.data(), data.size());
        this->write_memory(buffer, data.data(), data.size());

        if (c.arg(1) != 0)
        {
            this->write<uint64_t>(c.arg(1), card::ethernet_header);
        }

        if (c.arg(4) != 0)
        {
            this->write_memory(c.arg(4), data.data() + address_size, address_size);
        }

        if (c.arg(5) != 0)
        {
            this->write_memory(c.arg(5), data.data(), address_size);
        }

        if (c.arg(6) != 0)
        {
            this->write(c.arg(6), static_cast<uint16_t>(data[2 * address_size] << 8 | data[2 * address_size + 1]));
        }

        this->return_packet();

        return uefi::success;
    }

    bool uefi_emulator::impl::look_at_card(const uint64_t interrupts_place, const uint64_t buffer_place)
    {
        auto& driver = this->packet_driver;

        constexpr auto received = card::cause_received | card::cause_overrun | card::cause_few_descriptors;
        constexpr auto sent = card::cause_sent | card::cause_queue_empty;

        const auto causes = this->read_card(reg::causes);
        driver.interrupts |= (causes & received) != 0 ? snp::receive_interrupt : 0;
        driver.interrupts |= (causes & sent) != 0 ? snp::transmit_interrupt : 0;

        const auto is_connected = (this->read_card(reg::status) & card::status_link) != 0;
        this->write<uint8_t>(driver.mode + offsetof(snp::mode_data, media_present), is_connected ? 1 : 0);

        auto is_news = false;

        if (interrupts_place != 0)
        {
            is_news = driver.interrupts != 0;
            this->write<uint32_t>(interrupts_place, std::exchange(driver.interrupts, 0));
        }

        if (buffer_place != 0)
        {
            uint64_t recycled{};

            this->take_back_own_buffers();

            const auto entry = this->read<descriptor>(
                driver.memory + sent_ring_at + uint64_t{driver.next_recycled} * sizeof(descriptor)
            );

            if (driver.next_recycled != driver.next_sent && (entry.status & card::sent_done) != 0)
            {
                recycled = entry.buffer;
                driver.next_recycled = (driver.next_recycled + 1) % descriptors_sent;
                is_news = true;
            }

            this->write<uint64_t>(buffer_place, recycled);
        }

        return is_news;
    }

    uefi::status uefi_emulator::impl::set_receive_filters(const call& c)
    {
        const auto enabled = c.arg<uint32_t>(1);
        const auto disabled = c.arg<uint32_t>(2);
        const auto forgets_groups = c.arg<uint8_t>(3) != 0;
        const auto count = c.arg(4);
        const auto groups = c.arg(5);
        auto mode = this->read<snp::mode_data>(this->packet_driver.mode);

        if (((enabled | disabled) & ~mode.receive_filter_mask) != 0)
        {
            return uefi::invalid_parameter;
        }

        const auto takes_groups = (enabled & ~disabled & snp::receive_multicast) != 0 && !forgets_groups;

        if (takes_groups)
        {
            if (count == 0 || count > mode.multicast.size() || groups == 0)
            {
                return uefi::invalid_parameter;
            }

            std::vector<snp::hardware_address> list(static_cast<size_t>(count));
            this->read_memory(groups, list.data(), list.size() * sizeof(list.front()));

            if (!std::ranges::all_of(list, [](const auto& address) { return is_for_many(address); }))
            {
                return uefi::invalid_parameter;
            }

            mode.multicast = {};
            std::ranges::copy(list, mode.multicast.begin());
            mode.multicast_count = static_cast<uint32_t>(count);
        }

        if (forgets_groups)
        {
            mode.multicast = {};
            mode.multicast_count = 0;
        }

        mode.receive_filter_setting = (mode.receive_filter_setting | enabled) & ~disabled;
        this->write(this->packet_driver.mode, mode);
        this->filter_received();

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::tell_statistics(const call& c)
    {
        const auto resets = c.arg<uint8_t>(1) != 0;
        const auto size_place = c.arg(2);
        const auto table = c.arg(3);
        const auto room = size_place != 0 ? this->read<uint64_t>(size_place) : 0;

        if ((!resets && size_place == 0) || (room != 0 && table == 0))
        {
            return uefi::invalid_parameter;
        }

        this->collect_card_counters();

        auto& sums = this->packet_driver.statistics;
        auto result = uefi::success;

        if (size_place != 0)
        {
            auto told = sums;

            for (const auto unknown : snp::unknown_statistics)
            {
                told[unknown] = ~uint64_t{0};
            }

            const auto part = std::min<uint64_t>(room, sizeof(told));
            this->write_memory(table, told.data(), static_cast<size_t>(part));
            this->write<uint64_t>(size_place, sizeof(told));
            result = part < sizeof(told) ? uefi::buffer_too_small : uefi::success;
        }

        if (resets)
        {
            sums = {};
        }

        return result;
    }

    void uefi_emulator::impl::build_network()
    {
        const auto* device = this->driven_card();

        if (device == nullptr)
        {
            return;
        }

        auto& driver = this->packet_driver;
        driver.protocol = this->allocate_firmware(snp::size);
        driver.mode = this->allocate_firmware(sizeof(snp::mode_data));
        driver.packet_event = this->allocate_firmware(0x10);

        this->events[driver.packet_event] = event{};

        snp::hardware_address own{};
        std::ranges::copy(network_card::address, own.begin());

        snp::hardware_address everyone{};
        std::fill_n(everyone.begin(), address_size, uint8_t{0xFF});

        const snp::mode_data mode{
            .state = snp::stopped,
            .hardware_address_size = address_size,
            .media_header_size = card::ethernet_header,
            .max_packet_size = largest_payload,
            .settings_size = settings_size,
            .settings_access_size = settings_word,
            .receive_filter_mask = snp::all_filters,
            .max_multicast_count = snp::most_groups,
            .current = own,
            .broadcast = everyone,
            .permanent = own,
            .interface_type = snp::ethernet_interface,
            .address_changeable = 1,
            .multiple_transmits = 1,
            .media_present_supported = 1,
            .media_present = 1,
        };

        this->write(driver.mode, mode);
        this->write<uint64_t>(driver.protocol, snp::revision_value);
        this->write<uint64_t>(driver.protocol + snp::wait_for_packet, driver.packet_event);
        this->write<uint64_t>(driver.protocol + snp::mode, driver.mode);

        // A service there is in some states of the interface only.
        const auto in_state = [this](const uint32_t least, handler function) -> handler {
            return [this, least, function = std::move(function)](call& c) {
                if (c.arg(0) != this->packet_driver.protocol)
                {
                    return uefi::invalid_parameter;
                }

                const auto state = this->read<uint32_t>(this->packet_driver.mode);

                if (state < least)
                {
                    return state == snp::stopped ? uefi::not_started : uefi::device_error;
                }

                return this->read_card(reg::status) == no_answer ? uefi::device_error : function(c);
            };
        };

        // Who asks again and again whether something came is waiting for it.
        const auto wait_a_moment = [this](call& c, const uefi::status status) {
            this->pass_a_moment();
            this->fire_due_timers();
            c.deferred = true;
            this->run_notifications({answer{status}});

            return status;
        };

        std::map<std::string_view, handler> handlers{};
        handlers["Start"] = in_state(snp::stopped, [this](call&) { return this->start_interface(); });
        handlers["Stop"] = in_state(snp::started, [this](call&) { return this->stop_interface(); });

        handlers["Initialize"] = in_state(snp::started, [this](call& c) {
            const auto is_started = this->read<uint32_t>(this->packet_driver.mode) == snp::started;
            return is_started && (c.arg(1) != 0 || c.arg(2) != 0) ? uefi::unsupported : this->initialize_interface();
        });

        handlers["Reset"] = in_state(snp::initialized, [this](call&) {
            this->start_card();
            return uefi::success;
        });

        handlers["Shutdown"] = in_state(snp::initialized, [this](call&) {
            this->shut_interface();
            return uefi::success;
        });

        handlers["ReceiveFilters"] = in_state(snp::initialized, [this](call& c) {
            return this->set_receive_filters(c);
        });

        handlers["StationAddress"] = in_state(snp::initialized, [this](call& c) {
            const auto resets = c.arg<uint8_t>(1) != 0;

            if (!resets && c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            snp::hardware_address next{};

            if (!resets)
            {
                this->read_memory(c.arg(2), next.data(), address_size);

                if (is_for_many(next))
                {
                    return uefi::invalid_parameter;
                }
            }

            this->change_network_mode([&](snp::mode_data& now) { now.current = resets ? now.permanent : next; });
            this->filter_received();

            return uefi::success;
        });

        handlers["Statistics"] = in_state(snp::initialized, [this](call& c) { return this->tell_statistics(c); });

        handlers["MCastIpToMac"] = in_state(snp::initialized, [this](call& c) {
            const auto group = c.arg(3) != 0 ? this->card_of_group(c.arg<uint8_t>(1) != 0, c.arg(2)) : std::nullopt;

            if (group)
            {
                this->write(c.arg(3), *group);
            }

            return group ? uefi::success : uefi::invalid_parameter;
        });

        handlers["NvData"] = in_state(snp::initialized, [this](call& c) {
            const auto offset = c.arg(2);
            const auto size = c.arg(3);

            if (c.arg(4) == 0 || offset % settings_word != 0 || size % settings_word != 0 || offset > settings_size
                || size > settings_size - offset)
            {
                return uefi::invalid_parameter;
            }

            if (c.arg<uint8_t>(1) == 0)
            {
                return uefi::unsupported;
            }

            for (uint64_t at = 0; at < size; at += settings_word)
            {
                constexpr uint32_t start = 1;

                this->write_card(reg::serial_read, static_cast<uint32_t>((offset + at) / settings_word) << 8 | start);
                this->write(c.arg(4) + at, static_cast<uint16_t>(this->read_card(reg::serial_read) >> 16));
            }

            return uefi::success;
        });

        handlers["GetStatus"] = in_state(snp::initialized, [this, wait_a_moment](call& c) {
            if (c.arg(1) == 0 && c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            return this->look_at_card(c.arg(1), c.arg(2)) ? uefi::success : wait_a_moment(c, uefi::success);
        });

        handlers["Transmit"] = in_state(snp::initialized, [this](call& c) { return this->send_packet(c); });

        handlers["Receive"] = in_state(snp::initialized, [this, wait_a_moment](call& c) {
            const auto status = this->receive_packet(c);
            return status == uefi::not_ready ? wait_a_moment(c, status) : status;
        });

        this->fill_table(driver.protocol, snp::first_service, "SimpleNetwork", snp::names, handlers);

        std::vector<uint8_t> interface(own.begin(), own.end());
        interface.push_back(snp::ethernet_interface);

        std::vector<uint8_t> node{};
        uefi::put_node(node, uefi::device_path::type_messaging, uefi::device_path::subtype_mac_address, interface);

        uint64_t handle{};

        this->install_protocol(
            handle, uefi::guids::device_path, this->add_bus_path(std::pair{network_card::pci_device, uint8_t{0}}, node)
        );

        this->install_protocol(handle, uefi::guids::simple_network, driver.protocol);
        this->build_network_children(handle);
        this->build_base_code(std::move(node));
    }
}
