#include "../uefi_internal.hpp"
#include "uefi_packets.hpp"

#include <algorithm>
#include <ranges>
#include <set>

// EFI_UDP4_PROTOCOL (UEFI 2.10, 30.1).

namespace sogen
{
    namespace
    {
        namespace ip4 = uefi::ip4;
        using uefi::ip_stack;
        using namespace uefi::packets;

        constexpr uint64_t microsecond = 1'000;
        constexpr uint32_t everybody = 0xFFFFFFFF;
        constexpr size_t largest_datagram = 0xFFFF - 28;
        constexpr uint64_t transmission_table = 0x18;

        // Of what a token that receives is handed: the stamp of time, the event that gives it back, the addresses, the
        // length and the one piece it is in.
        constexpr uint64_t reception_event = 0x10;
        constexpr uint64_t reception_session = 0x18;
        constexpr uint64_t reception_length = 0x24;
        constexpr uint64_t reception_count = 0x28;
        constexpr uint64_t reception_table = 0x30;
        constexpr uint64_t reception_data = 0x40;

        ip4::address address_of(const uint32_t value)
        {
            return {
                static_cast<uint8_t>(value >> 24),
                static_cast<uint8_t>(value >> 16),
                static_cast<uint8_t>(value >> 8),
                static_cast<uint8_t>(value),
            };
        }

        // What an answer of ICMP (RFC 792) to a datagram means.
        uefi::status status_of(const std::span<const uint8_t> refusal)
        {
            constexpr uint8_t unreachable = 3;

            constexpr std::array<uefi::status, 4> reasons{
                uefi::network_unreachable,
                uefi::host_unreachable,
                uefi::protocol_unreachable,
                uefi::port_unreachable,
            };

            return refusal[0] == unreachable && refusal[1] < reasons.size() ? reasons[refusal[1]] : uefi::icmp_error;
        }

        bool takes(const ip4::udp_config& config, const uint16_t port, const ip_stack::datagram& message)
        {
            if (config.promiscuous != 0)
            {
                return true;
            }

            const auto from = get32(config.remote, 0);

            return (config.any_port != 0 || port == message.to_port)
                && (message.to != everybody || config.broadcast != 0) && (from == 0 || from == message.from)
                && (config.remote_port == 0 || config.remote_port == message.from_port);
        }

        // Whether all is the same that cannot be changed while the child is at work.
        bool is_the_same_place(const ip4::udp_config& a, const ip4::udp_config& b)
        {
            return a.broadcast == b.broadcast && a.promiscuous == b.promiscuous && a.any_port == b.any_port
                && a.duplicate_port == b.duplicate_port && a.default_address == b.default_address
                && a.station == b.station && a.mask == b.mask && a.station_port == b.station_port
                && a.remote == b.remote && a.remote_port == b.remote_port;
        }
    }

    // Each datagram goes to every child that wants it, and what could not be delivered to the one that sent it.
    void uefi_emulator::impl::hand_out_datagrams()
    {
        auto children = this->network_children | std::views::values
            | std::views::filter([](const network_child& child) {
                            return child.kind == child_kind::udp && child.configured;
                        });

        std::set<uint16_t> ports{};

        for (const auto& child : children)
        {
            ports.insert(child.port);

            if (child.udp.any_port != 0)
            {
                ports.insert(ip_stack::every_port);
            }
        }

        const auto now = this->machine_time();

        for (const auto number : ports)
        {
            auto* port = this->network_stack.find_port(number);

            for (; port != nullptr && !port->came.empty(); port->came.pop_front())
            {
                const auto& message = port->came.front();

                for (auto& child : children)
                {
                    if (takes(child.udp, child.port, message))
                    {
                        const auto patience = child.udp.receive_timeout * microsecond;
                        child.came.push_back({.message = message, .until = patience != 0 ? now + patience : 0});
                    }
                }
            }

            if (port == nullptr || port->refusal.size() < 2)
            {
                continue;
            }

            const auto status = status_of(std::exchange(port->refusal, {}));

            for (auto& child : children)
            {
                const auto waits = std::ranges::find(child.tokens, network_token::work::receive, &network_token::what);

                if (child.port == number && waits != child.tokens.end())
                {
                    this->end_token(*waits, status);
                    child.tokens.erase(waits);
                }
            }
        }
    }

    std::optional<uefi::status> uefi_emulator::impl::look_at_udp(network_child& child, network_token& token)
    {
        if (token.what == network_token::work::send)
        {
            const auto neighbour = static_cast<uint32_t>(token.goal);

            if (this->network_stack.gave_up(neighbour))
            {
                return uefi::host_unreachable;
            }

            return this->network_stack.waits_for(neighbour) ? std::nullopt : std::optional{uefi::success};
        }

        if (child.came.empty())
        {
            return std::nullopt;
        }

        const auto message = std::move(child.came.front().message);

        child.came.pop_front();

        const auto size = static_cast<uint32_t>(message.data.size());
        const auto place = this->allocate_pool(uefi::boot_services_data, reception_data + size);

        if (place == 0)
        {
            return uefi::out_of_resources;
        }

        this->write(place, std::array<uint8_t, reception_data>{});
        this->write(place + reception_event, this->event_that_recycles(place));

        this->write(
            place + reception_session,
            ip4::udp_session{
                .source = address_of(message.from),
                .source_port = message.from_port,
                .destination = address_of(message.to),
                .destination_port = message.to_port,
            }
        );

        this->write(place + reception_length, size);
        this->write(place + reception_count, uint32_t{size != 0 ? 1U : 0U});
        this->write(place + reception_table, ip4::fragment{.length = size, .buffer = place + reception_data});

        this->emu.write_memory(place + reception_data, message.data.data(), message.data.size());
        this->write(token.place + offsetof(ip4::token, packet), place);

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::configure_udp(network_child& child, const uint64_t place)
    {
        if (place == 0)
        {
            this->settle_child(child);
            return uefi::success;
        }

        const auto wanted = this->read<ip4::udp_config>(place);

        if (child.configured)
        {
            if (!is_the_same_place(child.udp, wanted))
            {
                return uefi::already_started;
            }

            child.udp = wanted;

            return uefi::success;
        }

        const auto remote = get32(wanted.remote, 0);

        if (remote != 0 && (remote >= 0xE0000000 || wanted.remote_port == 0))
        {
            return uefi::invalid_parameter;
        }

        if (const auto status = this->take_address(wanted.default_address != 0, wanted.station, wanted.mask);
            status != uefi::success)
        {
            return status;
        }

        const auto shares = [&wanted](const network_child& other) {
            return other.kind == child_kind::udp && other.configured && other.port == wanted.station_port
                && other.udp.duplicate_port != 0 && wanted.duplicate_port != 0;
        };

        auto port = this->network_stack.open_port(wanted.station_port);

        if (!port && std::ranges::any_of(this->network_children | std::views::values, shares))
        {
            port = wanted.station_port;
        }

        if (!port)
        {
            return uefi::access_denied;
        }

        if (wanted.any_port != 0)
        {
            this->network_stack.open_every_port();
        }

        child.configured = true;
        child.udp = wanted;
        child.port = *port;
        child.udp.station_port = *port;

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::send_from(network_child& child, const uint64_t token)
    {
        const auto place = token != 0 ? this->read<uint64_t>(token + offsetof(ip4::token, packet)) : 0;

        if (place == 0)
        {
            return uefi::invalid_parameter;
        }

        const auto wanted = this->read<ip4::udp_transmission>(place);
        const auto session = wanted.session != 0 ? this->read<ip4::udp_session>(wanted.session) : ip4::udp_session{};
        const auto named = get32(session.destination, 0);
        const auto to = named != 0 ? named : get32(child.udp.remote, 0);
        const auto to_port = session.destination_port != 0 ? session.destination_port : child.udp.remote_port;

        if (to == 0 || to_port == 0 || wanted.count == 0)
        {
            return uefi::invalid_parameter;
        }

        if (wanted.length > largest_datagram)
        {
            return uefi::bad_buffer_size;
        }

        auto data = this->gather(place + transmission_table, wanted.count, wanted.length);

        if (!data)
        {
            return uefi::invalid_parameter;
        }

        const auto neighbour = this->network_stack.next_hop(to);

        if (neighbour == 0)
        {
            return uefi::not_found;
        }

        const auto now = this->machine_time();
        const auto patience = child.udp.transmit_timeout * microsecond;

        const auto status = this->begin_token(
            child,
            {
                .place = token,
                .what = network_token::work::send,
                .until = patience != 0 ? now + patience : 0,
                .goal = neighbour,
            },
            false
        );

        if (status == uefi::success)
        {
            this->network_stack.set_header(child.udp.time_to_live, child.udp.type_of_service);

            this->network_stack.send_datagram(
                {
                    .from = this->network_stack.configuration().address,
                    .to = to,
                    .from_port = session.source_port != 0 ? session.source_port : child.port,
                    .to_port = to_port,
                    .data = std::move(*data),
                },
                now
            );

            this->service_children();
        }

        return status;
    }

    void uefi_emulator::impl::build_udp()
    {
        constexpr auto kind = child_kind::udp;
        std::map<std::string_view, handler> handlers{};

        handlers["GetModeData"] = this->for_child(kind, [this](const network_child& child, call& c) {
            this->poll_network(c);

            if (c.arg(1) != 0 && child.configured)
            {
                this->write(c.arg(1), child.udp);
            }

            this->write_lower_modes(c.arg(2), c.arg(3), c.arg(4));

            return c.arg(1) != 0 && !child.configured ? uefi::not_started : uefi::success;
        });

        handlers["Configure"] = this->for_child(kind, [this](network_child& child, call& c) {
            return this->configure_udp(child, c.arg(1));
        });

        handlers["Routes"] = this->for_ready_child(kind, [this](const network_child&, call& c) {
            return this->change_route(c.arg<uint8_t>(1) != 0, c.arg(2), c.arg(3), c.arg(4));
        });

        handlers["Transmit"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->send_from(child, c.arg(1));
        });

        handlers["Receive"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return c.arg(1) != 0 ? this->begin_token(child, {.place = c.arg(1), .what = network_token::work::receive})
                                 : uefi::invalid_parameter;
        });

        handlers["Cancel"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->cancel_tokens(child, c.arg(1), uefi::aborted);
        });

        handlers["Poll"] = this->for_child(kind, [this](const network_child&, call& c) {
            return this->poll_network(c);
        });

        this->build_children_of(kind, "Udp4", ip4::udp_names, handlers);
    }
}
