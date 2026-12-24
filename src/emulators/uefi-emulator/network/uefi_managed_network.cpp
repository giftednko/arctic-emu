#include "../uefi_internal.hpp"
#include "uefi_packets.hpp"

#include <algorithm>
#include <ranges>

// EFI_MANAGED_NETWORK_PROTOCOL (UEFI 2.10, 25.1): the frames of the card, shared by all who want them.

namespace sogen
{
    namespace
    {
        namespace ip4 = uefi::ip4;
        namespace snp = uefi::simple_network;
        namespace managed = uefi::managed_network;
        using namespace uefi::packets;

        constexpr uint64_t microsecond = 1'000;
        constexpr size_t card_size = std::tuple_size_v<uefi::hardware_address>;
        constexpr size_t header_size = 2 * card_size + sizeof(uint16_t);
        constexpr uint32_t largest_payload = 1500;

        bool is_group(const uint8_t first)
        {
            return (first & 1) != 0;
        }

        bool is_for_everybody(const std::span<const uint8_t> frame)
        {
            return std::ranges::all_of(frame.first(card_size), [](const uint8_t part) { return part == 0xFF; });
        }

        uefi::hardware_address card_at(const std::span<const uint8_t> frame, const size_t place)
        {
            uefi::hardware_address card{};
            std::ranges::copy(frame.subspan(place, card.size()), card.begin());

            return card;
        }
    }

    bool uefi_emulator::impl::takes_frame(const network_child& child, const std::span<const uint8_t> frame) const
    {
        const auto& wanted = child.managed;

        if (wanted.protocol_filter != 0 && wanted.protocol_filter != get16(frame, 2 * card_size))
        {
            return false;
        }

        if (wanted.promiscuous != 0)
        {
            return true;
        }

        if (is_for_everybody(frame))
        {
            return wanted.broadcast != 0;
        }

        if (is_group(frame[0]))
        {
            return wanted.multicast != 0 && std::ranges::find(child.groups, card_at(frame, 0)) != child.groups.end();
        }

        const auto own = this->read<snp::mode_data>(this->packet_driver.mode).current;

        return wanted.unicast != 0 && std::ranges::equal(frame.first(card_size), std::span{own}.first(card_size));
    }

    void uefi_emulator::impl::hand_out_frame(const std::vector<uint8_t>& frame)
    {
        if (frame.size() < header_size)
        {
            return;
        }

        for (auto& child : this->network_children | std::views::values)
        {
            if (child.kind == child_kind::managed && child.configured && this->takes_frame(child, frame))
            {
                const auto patience = child.managed.received_queue_timeout * microsecond;

                child.came.push_back(
                    {.message = {.data = frame}, .until = patience != 0 ? this->machine_time() + patience : 0}
                );
            }
        }
    }

    // What the card lets in is what any of the children wants, and what the firmware itself does.
    void uefi_emulator::impl::open_card_for_children()
    {
        uint32_t wanted = snp::receive_unicast | snp::receive_broadcast;

        for (const auto& child : this->network_children | std::views::values)
        {
            const auto takes = child.kind == child_kind::managed && child.configured;
            wanted |= takes && child.managed.promiscuous != 0 ? snp::receive_promiscuous : 0;

            wanted |= takes && child.managed.multicast != 0 && !child.groups.empty()
                ? snp::receive_promiscuous_multicast
                : 0;
        }

        constexpr uint32_t of_children = snp::receive_promiscuous | snp::receive_promiscuous_multicast;

        this->change_network_mode([wanted](snp::mode_data& now) {
            now.receive_filter_setting = (now.receive_filter_setting & ~of_children) | wanted;
        });

        this->filter_received();
    }

    std::optional<uefi::status> uefi_emulator::impl::look_at_managed(network_child& child, const network_token& token)
    {
        if (token.what == network_token::work::send)
        {
            return this->frames_to_send.empty() ? std::optional{uefi::success} : std::nullopt;
        }

        if (child.came.empty())
        {
            return std::nullopt;
        }

        const auto frame = std::move(child.came.front().message.data);

        child.came.pop_front();

        const auto place = this->allocate_pool(uefi::boot_services_data, sizeof(managed::reception) + frame.size());

        if (place == 0)
        {
            return uefi::out_of_resources;
        }

        const auto data = place + sizeof(managed::reception);
        const auto is_broadcast = is_for_everybody(frame);

        this->write(
            place,
            managed::reception{
                .time = child.managed.timestamps != 0 ? this->time_of_day() : uefi::time{},
                .recycle = this->event_that_recycles(place),
                .packet_length = static_cast<uint32_t>(frame.size()),
                .header_length = header_size,
                .address_length = card_size,
                .data_length = static_cast<uint32_t>(frame.size() - header_size),
                .is_broadcast = is_broadcast ? uint8_t{1} : uint8_t{0},
                .is_multicast = !is_broadcast && is_group(frame[0]) ? uint8_t{1} : uint8_t{0},
                .is_promiscuous = child.managed.promiscuous,
                .protocol = get16(frame, 2 * card_size),
                .destination = data,
                .source = data + card_size,
                .header = data,
                .data = data + header_size,
            }
        );

        this->emu.write_memory(data, frame.data(), frame.size());
        this->write(token.place + offsetof(ip4::token, packet), place);

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::configure_managed(network_child& child, const uint64_t place)
    {
        if (place == 0)
        {
            this->settle_child(child);
        }
        else
        {
            const auto wanted = this->read<ip4::managed_config>(place);
            const auto drops = child.configured && wanted.flush_on_reset != 0;

            child.managed = wanted;
            child.configured = true;

            if (drops)
            {
                this->cancel_tokens(child, 0, uefi::aborted);
                child.came.clear();
            }
        }

        this->open_card_for_children();

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::change_groups(network_child& child, const bool joins, const uint64_t place)
    {
        const auto group = place != 0 ? this->read<uefi::hardware_address>(place) : uefi::hardware_address{};

        if (place != 0 ? !is_group(group[0]) : joins)
        {
            return uefi::invalid_parameter;
        }

        const auto known = std::ranges::find(child.groups, group);

        if (joins && known != child.groups.end())
        {
            return uefi::already_started;
        }

        if (joins)
        {
            child.groups.push_back(group);
        }
        else if (place == 0)
        {
            child.groups.clear();
        }
        else if (known == child.groups.end())
        {
            return uefi::not_found;
        }
        else
        {
            child.groups.erase(known);
        }

        this->open_card_for_children();

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::send_frame_of(network_child& child, const uint64_t token)
    {
        const auto place = token != 0 ? this->read<uint64_t>(token + offsetof(ip4::token, packet)) : 0;

        if (place == 0)
        {
            return uefi::invalid_parameter;
        }

        const auto wanted = this->read<managed::transmission>(place);
        const auto has_header = wanted.destination == 0;
        const auto length = uint64_t{wanted.data_length} + wanted.header_length;

        if (wanted.count == 0 || wanted.data_length > largest_payload
            || wanted.header_length != (has_header ? header_size : 0))
        {
            return uefi::invalid_parameter;
        }

        const auto pieces = place + sizeof(managed::transmission);
        const auto data = this->gather(pieces, wanted.count, static_cast<uint32_t>(length));

        if (!data || (has_header && this->read<ip4::fragment>(pieces).length < header_size))
        {
            return uefi::invalid_parameter;
        }

        std::vector<uint8_t> frame{};

        if (!has_header)
        {
            const auto from = wanted.source != 0 ? wanted.source
                                                 : this->packet_driver.mode + offsetof(snp::mode_data, current);

            add(frame, this->read<uefi::hardware_address>(wanted.destination));
            add(frame, this->read<uefi::hardware_address>(from));
            add16(frame, wanted.protocol);
        }

        add(frame, *data);

        const auto patience = child.managed.transmit_queue_timeout * microsecond;

        const auto status = this->begin_token(
            child,
            {
                .place = token,
                .what = network_token::work::send,
                .until = patience != 0 ? this->machine_time() + patience : 0,
            },
            false
        );

        if (status == uefi::success)
        {
            this->frames_to_send.push_back(std::move(frame));
            this->service_children();
        }

        return status;
    }

    void uefi_emulator::impl::build_managed_network()
    {
        constexpr auto kind = child_kind::managed;
        std::map<std::string_view, handler> handlers{};

        handlers["GetModeData"] = this->for_child(kind, [this](const network_child& child, call& c) {
            if (c.arg(1) != 0)
            {
                this->write(c.arg(1), child.managed);
            }

            if (c.arg(2) != 0)
            {
                this->write_card_mode(c.arg(2));
            }

            return child.configured ? uefi::success : uefi::not_started;
        });

        handlers["Configure"] = this->for_child(kind, [this](network_child& child, call& c) {
            return this->configure_managed(child, c.arg(1));
        });

        handlers["McastIpToMac"] = this->for_ready_child(kind, [this](const network_child&, call& c) {
            const auto group = c.arg(3) != 0 ? this->card_of_group(c.arg<uint8_t>(1) != 0, c.arg(2)) : std::nullopt;

            if (group)
            {
                this->write(c.arg(3), *group);
            }

            return group ? uefi::success : uefi::invalid_parameter;
        });

        handlers["Groups"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->change_groups(child, c.arg<uint8_t>(1) != 0, c.arg(2));
        });

        handlers["Transmit"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->send_frame_of(child, c.arg(1));
        });

        handlers["Receive"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return c.arg(1) != 0 ? this->begin_token(child, {.place = c.arg(1), .what = network_token::work::receive})
                                 : uefi::invalid_parameter;
        });

        handlers["Cancel"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->cancel_tokens(child, c.arg(1), uefi::aborted);
        });

        handlers["Poll"] = this->for_ready_child(kind, [this](const network_child&, call& c) {
            return this->poll_network(c);
        });

        this->build_children_of(kind, "ManagedNetwork", managed::names, handlers);
    }
}
