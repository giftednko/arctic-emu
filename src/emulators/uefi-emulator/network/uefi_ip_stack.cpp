#include "uefi_ip_stack.hpp"

#include "../state/uefi_archive.hpp"

#include <algorithm>

// The machine's side of ARP (RFC 826), IPv4 (RFC 791), the echo of ICMP (RFC 792), UDP (RFC 768), DHCP (RFC 2131 and
// 2132), DNS (RFC 1035) and TCP (RFC 9293), as far as a client on one network needs them: no packets in parts, no
// options of IPv4, and what comes of a connection before what is in front of it is asked for again.

namespace sogen::uefi
{
    namespace
    {
        using namespace packets;

        constexpr hardware_address everybody{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
        constexpr uint32_t broadcast = 0xFFFFFFFF;

        constexpr uint16_t name_port = 53;
        constexpr uint16_t address_server_port = 67;
        constexpr uint16_t address_client_port = 68;
        constexpr uint16_t first_free_port = 49152;

        constexpr uint64_t second = 1'000'000'000;
        constexpr uint32_t most_questions = 4;
        constexpr uint32_t most_resends = 6;
        constexpr size_t most_datagrams = 256;
        constexpr size_t most_waiting = 16;

        constexpr uint8_t segment_fin = 0x01;
        constexpr uint8_t segment_syn = 0x02;
        constexpr uint8_t segment_rst = 0x04;
        constexpr uint8_t segment_psh = 0x08;
        constexpr uint8_t segment_ack = 0x10;
        constexpr uint32_t whole_window = 0xFFFF;
        constexpr uint32_t assumed_largest_segment = 536;

        // DHCP: the fixed part of a message, what stands in front of its options, and the options used here.
        constexpr size_t lease_fixed = 236;
        constexpr uint32_t lease_cookie = 0x63825363;

        constexpr uint8_t option_mask = 1;
        constexpr uint8_t option_routers = 3;
        constexpr uint8_t option_name_servers = 6;
        constexpr uint8_t option_wanted_address = 50;
        constexpr uint8_t option_lease_time = 51;
        constexpr uint8_t option_kind = 53;
        constexpr uint8_t option_server = 54;
        constexpr uint8_t option_wanted_options = 55;

        constexpr std::array<uint8_t, 7>
            wanted_options{option_mask, option_routers, option_name_servers, 43, 60, 66, 67};

        constexpr uint8_t option_end = 255;
        constexpr uint8_t kind_discover = 1;
        constexpr uint8_t kind_offer = 2;
        constexpr uint8_t kind_request = 3;
        constexpr uint8_t kind_confirm = 5;
        constexpr uint8_t kind_refuse = 6;

        // Sequence numbers go round: the one is before the other when the way from it is the shorter one.
        bool is_before(const uint32_t a, const uint32_t b)
        {
            return static_cast<int32_t>(a - b) < 0;
        }

        // It waits twice as long each time.
        uint64_t patience(const uint32_t tries)
        {
            return second << std::min(tries, 6U);
        }

        uint32_t address_in(const std::span<const uint8_t> option)
        {
            return option.size() >= sizeof(uint32_t) ? get32(option, 0) : 0;
        }

        // Behind a name of an answer, which is written out or ends with the place of one that is.
        std::optional<size_t> behind_name(const std::span<const uint8_t> message, size_t at)
        {
            while (at < message.size())
            {
                const auto length = message[at];

                if (length == 0)
                {
                    return at + 1;
                }

                if ((length & 0xC0) != 0)
                {
                    return at + 2;
                }

                at += size_t{1} + length;
            }

            return std::nullopt;
        }
    }

    std::span<const uint8_t> ip_stack::option_of(const std::span<const uint8_t> message, const uint8_t wanted)
    {
        for (auto at = lease_fixed + 4; at < message.size() && message[at] != option_end;)
        {
            if (message[at] == 0)
            {
                ++at;
                continue;
            }

            if (at + 2 > message.size() || at + 2 + message[at + 1] > message.size())
            {
                break;
            }

            if (message[at] == wanted)
            {
                return message.subspan(at + 2, message[at + 1]);
            }

            at += size_t{2} + message[at + 1];
        }

        return {};
    }

    ip_stack::ip_stack(frame_out send)
        : send_(std::move(send))
    {
    }

    // --[ Frames and packets ]----------------------------------------------------------------------------------------

    void ip_stack::send_frame(const hardware_address& to, const uint16_t type, const std::span<const uint8_t> body)
    {
        bytes frame{};
        frame.reserve(std::max(frame_header + body.size(), smallest_frame));
        add(frame, to);
        add(frame, this->card_);
        add16(frame, type);
        add(frame, body);
        frame.resize(std::max(frame.size(), smallest_frame));
        this->send_(frame);
    }

    void ip_stack::ask_for_card(const uint32_t address)
    {
        bytes question{0, 1, 8, 0, 6, 4, 0, 1};
        add(question, this->card_);
        add32(question, this->settings_.address);
        add(question, hardware_address{});
        add32(question, address);
        this->send_frame(everybody, type_arp, question);
    }

    std::optional<hardware_address> ip_stack::card_of(const uint32_t address, const uint64_t now)
    {
        this->now_ = now;

        if (const auto known = this->neighbours_.find(address); known != this->neighbours_.end())
        {
            return known->second;
        }

        const auto [waiting, is_new] = this->waiting_.try_emplace(address);

        if (is_new || waiting->second.tries > most_questions)
        {
            waiting->second.tries = 1;
            waiting->second.again_at = now + second;
            this->ask_for_card(address);
        }

        return std::nullopt;
    }

    uint32_t ip_stack::next_hop(const uint32_t address) const
    {
        const auto& own = this->settings_;
        const auto is_near = (address & own.mask) == (own.address & own.mask);

        return is_near || own.router == 0 ? address : own.router;
    }

    bool ip_stack::waits_for(const uint32_t neighbour) const
    {
        const auto found = this->waiting_.find(neighbour);
        return found != this->waiting_.end() && !found->second.packets.empty();
    }

    bool ip_stack::gave_up(const uint32_t address) const
    {
        const auto waiting = this->waiting_.find(address);
        return waiting != this->waiting_.end() && waiting->second.tries > most_questions;
    }

    void ip_stack::send_packet(
        const uint32_t from,
        const uint32_t to,
        const uint8_t protocol,
        const std::span<const uint8_t> body
    )
    {
        constexpr uint16_t whole_packet = 0x4000;
        bytes packet{0x45, this->type_of_service_};

        packet.reserve(packet_header + body.size());

        add16(packet, static_cast<uint16_t>(packet_header + body.size()));
        add16(packet, ++this->identification_);
        add16(packet, whole_packet);

        packet.push_back(this->time_to_live_);
        packet.push_back(protocol);
        add16(packet, 0);
        add32(packet, from);
        add32(packet, to);
        set16(packet, 10, static_cast<uint16_t>(~folded(sum_of(packet))));
        add(packet, body);

        const auto& own = this->settings_;

        if (to == broadcast || (own.mask != 0 && to == (own.address | ~own.mask)))
        {
            this->send_frame(everybody, type_ipv4, packet);
            return;
        }

        const auto next = this->next_hop(to);

        if (const auto card = this->card_of(next, this->now_))
        {
            this->send_frame(*card, type_ipv4, packet);
            return;
        }

        auto& waiting = this->waiting_.at(next).packets;

        if (waiting.size() < most_waiting)
        {
            waiting.push_back(std::move(packet));
        }
    }

    void ip_stack::take(const std::span<const uint8_t> frame, const uint64_t now)
    {
        this->now_ = now;

        if (frame.size() < frame_header)
        {
            return;
        }

        const auto to = frame.first(this->card_.size());
        const auto is_for_group = (to[0] & 1) != 0 && (this->reception_.groups || !this->reception_.further.empty());

        if (!this->reception_.everything && !is_for_group && !std::ranges::equal(to, this->card_)
            && !std::ranges::equal(to, everybody))
        {
            return;
        }

        const auto body = frame.subspan(frame_header);

        switch (get16(frame, 12))
        {
        case type_arp:
            this->take_address_message(body);
            break;

        case type_ipv4:
            this->take_packet(body);
            break;

        default:
            break;
        }
    }

    void ip_stack::take_address_message(const std::span<const uint8_t> body)
    {
        constexpr size_t size = 28;
        constexpr std::array<uint8_t, 6> ethernet_and_ipv4{0, 1, 8, 0, 6, 4};
        constexpr uint16_t question = 1;

        if (body.size() < size || !std::ranges::equal(body.first(ethernet_and_ipv4.size()), ethernet_and_ipv4))
        {
            return;
        }

        hardware_address card{};
        std::ranges::copy(body.subspan(8, card.size()), card.begin());

        const auto address = get32(body, 14);
        const auto wanted = get32(body, 24);

        if (address != 0)
        {
            this->neighbours_[address] = card;

            if (const auto waiting = this->waiting_.extract(address); !waiting.empty())
            {
                for (const auto& packet : waiting.mapped().packets)
                {
                    this->send_frame(card, type_ipv4, packet);
                }
            }
        }

        if (get16(body, 6) == question && this->settings_.address != 0 && wanted == this->settings_.address)
        {
            bytes answer{0, 1, 8, 0, 6, 4, 0, 2};
            add(answer, this->card_);
            add32(answer, this->settings_.address);
            add(answer, card);
            add32(answer, address);
            this->send_frame(card, type_arp, answer);
        }
    }

    void ip_stack::take_packet(const std::span<const uint8_t> body)
    {
        constexpr uint16_t in_parts = 0x3FFF;

        if (body.size() < packet_header || (body[0] >> 4) != 4)
        {
            return;
        }

        const auto header = size_t{4} * (body[0] & 0xF);
        const size_t length = get16(body, 2);

        if (header < packet_header || length < header || length > body.size() || (get16(body, 6) & in_parts) != 0
            || folded(sum_of(body.first(header))) != 0xFFFF)
        {
            return;
        }

        const auto from = get32(body, 12);
        const auto to = get32(body, 16);
        const auto& own = this->settings_;
        const auto is_for_all = to == broadcast || (own.mask != 0 && to == (own.address | ~own.mask));

        // Who asks for an address is answered at the one that is offered.
        const auto has_none_yet = this->lease_.waits_for != 0;
        const auto& [everything, groups, further] = this->reception_;

        const auto is_wanted = everything || (groups && (to >> 28) == 0xE)
            || std::ranges::find(further, to) != further.end();

        if (to != own.address && !is_for_all && !has_none_yet && !is_wanted)
        {
            return;
        }

        const auto content = body.subspan(header, length - header);

        switch (body[9])
        {
        case protocol_udp:
            this->take_datagram(from, to, content);
            break;

        case protocol_icmp:
            this->take_message(from, content);
            break;

        case protocol_tcp:
            if (to == own.address)
            {
                this->take_segment(from, content);
            }

            break;

        default:
            break;
        }
    }

    void ip_stack::take_message(const uint32_t from, const std::span<const uint8_t> body)
    {
        constexpr uint8_t unreachable = 3;
        constexpr uint8_t echo = 8;
        constexpr size_t header = 8;

        if (body.size() < header || folded(sum_of(body)) != 0xFFFF)
        {
            return;
        }

        if (body[0] == echo && this->settings_.address != 0)
        {
            bytes answer(body.begin(), body.end());
            answer[0] = 0;
            set16(answer, 2, 0);
            set16(answer, 2, static_cast<uint16_t>(~folded(sum_of(answer))));
            this->send_packet(this->settings_.address, from, protocol_icmp, answer);
        }

        // Behind its header is the packet that could not be delivered, with the ports of a datagram.
        const auto packet = body.subspan(header);
        const auto its_header = packet.empty() ? 0 : size_t{4} * (packet[0] & 0xF);

        if (body[0] == unreachable && packet.size() >= std::max(its_header, packet_header) + 4
            && packet[9] == protocol_udp)
        {
            if (auto* port = this->find_port(get16(packet, its_header)))
            {
                port->refusal.assign(body.begin(), body.end());
            }
        }
    }

    // --[ Datagrams ]-------------------------------------------------------------------------------------------------

    uint16_t ip_stack::free_port()
    {
        const auto is_taken = [this](const uint16_t port) {
            return this->ports_.contains(port) || std::ranges::any_of(this->connections_, [port](const auto& entry) {
                       return entry.second.own_port == port;
                   });
        };

        auto port = first_free_port;

        while (is_taken(port))
        {
            ++port;
        }

        return port;
    }

    std::optional<uint16_t> ip_stack::open_port(const uint16_t number)
    {
        const auto own = number != 0 ? number : this->free_port();
        return this->ports_.try_emplace(own).second ? std::optional{own} : std::nullopt;
    }

    ip_stack::port* ip_stack::find_port(const uint16_t number)
    {
        const auto found = this->ports_.find(number);
        return found != this->ports_.end() ? &found->second : nullptr;
    }

    void ip_stack::send_datagram(const datagram& message, const uint64_t now)
    {
        this->now_ = now;

        bytes body{};
        body.reserve(datagram_header + message.data.size());

        add16(body, message.from_port);
        add16(body, message.to_port);
        add16(body, static_cast<uint16_t>(datagram_header + message.data.size()));
        add16(body, 0);

        add(body, message.data);

        const auto sum = static_cast<uint16_t>(
            ~folded(sum_of_ends(message.from, message.to, protocol_udp, body.size()) + sum_of(body))
        );

        set16(body, 6, sum != 0 ? sum : uint16_t{0xFFFF});
        this->send_packet(message.from, message.to, protocol_udp, body);
    }

    void ip_stack::take_datagram(const uint32_t from, const uint32_t to, std::span<const uint8_t> body)
    {
        if (body.size() < datagram_header || get16(body, 4) < datagram_header || get16(body, 4) > body.size())
        {
            return;
        }

        body = body.first(get16(body, 4));

        if (get16(body, 6) != 0 && folded(sum_of_ends(from, to, protocol_udp, body.size()) + sum_of(body)) != 0xFFFF)
        {
            return;
        }

        const auto from_port = get16(body, 0);
        const auto to_port = get16(body, 2);
        const auto data = body.subspan(datagram_header);
        auto* port = this->find_port(to_port);

        port = port != nullptr ? port : this->find_port(every_port);

        if (port != nullptr)
        {
            if (port->came.size() < most_datagrams)
            {
                port->came.push_back({
                    .from = from,
                    .to = to,
                    .from_port = from_port,
                    .to_port = to_port,
                    .data = {data.begin(), data.end()},
                });
            }
        }
        else if (to_port == address_client_port && from_port == address_server_port)
        {
            this->take_lease_message(data);
        }
        else if (from_port == name_port)
        {
            this->take_name_answer(data);
        }
    }

    // --[ An address of its own ]-------------------------------------------------------------------------------------

    void ip_stack::ask_for_address(std::vector<uint8_t> further_options, const uint64_t now)
    {
        this->now_ = now;
        this->settings_ = {};

        this->lease_ = {
            .waits_for = kind_offer,
            .transaction = 0x41524300 + ++this->last_number_,
            .further_options = std::move(further_options),
        };

        this->send_lease_message();
    }

    void ip_stack::send_lease_message()
    {
        auto& asked = this->lease_;
        const auto requests = asked.waits_for == kind_confirm;
        bytes message{1, 1, 6, 0};

        add32(message, asked.transaction);
        message.resize(28);
        add(message, this->card_);
        message.resize(lease_fixed);
        add32(message, lease_cookie);
        add(message, std::array<uint8_t, 3>{option_kind, 1, requests ? kind_request : kind_discover});

        if (requests)
        {
            add(message, std::array<uint8_t, 2>{option_wanted_address, 4});
            add32(message, asked.offered.address);
            add(message, std::array<uint8_t, 2>{option_server, 4});
            add32(message, asked.server);
        }

        add(message, std::array<uint8_t, 2>{option_wanted_options, static_cast<uint8_t>(wanted_options.size())});
        add(message, wanted_options);
        add(message, asked.further_options);

        message.push_back(option_end);

        ++asked.tries;
        asked.again_at = this->now_ + patience(asked.tries - 1);

        this->send_datagram(
            {.to = broadcast, .from_port = address_client_port, .to_port = address_server_port, .data = message},
            this->now_
        );

        if (!requests)
        {
            asked.question = std::move(message);
        }
    }

    void ip_stack::take_lease_message(const std::span<const uint8_t> message)
    {
        auto& asked = this->lease_;

        if (message.size() < lease_fixed + 4 || message[0] != 2 || get32(message, 4) != asked.transaction
            || get32(message, lease_fixed) != lease_cookie
            || !std::ranges::equal(message.subspan(28, this->card_.size()), this->card_))
        {
            return;
        }

        const auto kind = option_of(message, option_kind);

        if (kind.size() != 1 || asked.waits_for == 0)
        {
            return;
        }

        if (asked.waits_for == kind_confirm && kind[0] == kind_refuse)
        {
            asked.how = progress::refused;
            asked.waits_for = 0;

            return;
        }

        if (kind[0] != asked.waits_for)
        {
            return;
        }

        const auto is_offer = kind[0] == kind_offer;
        (is_offer ? asked.offer : asked.confirmation).assign(message.begin(), message.end());

        asked.offered = {
            .address = get32(message, 16),
            .mask = address_in(option_of(message, option_mask)),
            .router = address_in(option_of(message, option_routers)),
        };

        const auto servers = option_of(message, option_name_servers);

        for (size_t at = 0; at + 4 <= servers.size(); at += 4)
        {
            asked.offered.name_servers.push_back(get32(servers, at));
        }

        asked.server = address_in(option_of(message, option_server));
        asked.seconds = address_in(option_of(message, option_lease_time));
        asked.tries = 0;
        asked.waits_for = is_offer ? kind_confirm : 0;

        if (is_offer)
        {
            this->send_lease_message();
            return;
        }

        this->settings_ = asked.offered;
        asked.how = progress::done;
    }

    // --[ Names ]-----------------------------------------------------------------------------------------------------

    uint32_t ip_stack::ask_for_name(std::string name, const uint64_t now, std::vector<uint32_t> servers)
    {
        this->now_ = now;

        const auto id = ++this->last_number_;
        auto& asked = this->questions_[id];

        asked.name = std::move(name);
        asked.number = static_cast<uint16_t>(id);
        asked.servers = servers.empty() ? this->settings_.name_servers : std::move(servers);

        if (asked.servers.empty())
        {
            asked.how = progress::refused;
            return id;
        }

        this->send_name_question(asked);

        return id;
    }

    const ip_stack::name_question* ip_stack::question(const uint32_t id) const
    {
        const auto found = this->questions_.find(id);
        return found != this->questions_.end() ? &found->second : nullptr;
    }

    void ip_stack::send_name_question(name_question& asked)
    {
        constexpr uint16_t wants_recursion = 0x0100;
        constexpr size_t longest_part = 63;
        constexpr uint16_t port_for_names = 5353;

        bytes message{};
        add16(message, asked.number);
        add16(message, wants_recursion);
        add16(message, 1);

        message.resize(12);

        for (size_t at = 0; at < asked.name.size();)
        {
            const auto end = std::min(asked.name.find('.', at), asked.name.size());
            const auto part = std::string_view{asked.name}.substr(at, std::min(end - at, longest_part));

            message.push_back(static_cast<uint8_t>(part.size()));
            add(message, part);
            at = end + 1;
        }

        message.push_back(0);

        // An address of the Internet.
        add16(message, 1);
        add16(message, 1);

        const auto server = asked.servers[asked.tries % asked.servers.size()];

        ++asked.tries;
        asked.again_at = this->now_ + patience(asked.tries - 1);

        this->send_datagram(
            {
                .from = this->settings_.address,
                .to = server,
                .from_port = port_for_names,
                .to_port = name_port,
                .data = std::move(message),
            },
            this->now_
        );
    }

    void ip_stack::take_name_answer(const std::span<const uint8_t> message)
    {
        constexpr size_t header = 12;
        constexpr uint16_t is_answer = 0x8000;
        constexpr uint16_t failure = 0x000F;
        constexpr size_t record_header = 10;

        if (message.size() < header || (get16(message, 2) & is_answer) == 0)
        {
            return;
        }

        const auto asked = std::ranges::find_if(this->questions_, [&](const auto& entry) {
            return entry.second.how == progress::under_way && entry.second.number == get16(message, 0);
        });

        if (asked == this->questions_.end())
        {
            return;
        }

        auto& question = asked->second;
        std::optional<size_t> at = header;

        for (uint16_t i = 0; at && i < get16(message, 4); ++i)
        {
            at = behind_name(message, *at);
            at = at ? std::optional{*at + 4} : at;
        }

        for (uint16_t i = 0; at && i < get16(message, 6); ++i)
        {
            at = behind_name(message, *at);

            if (!at || *at + record_header > message.size()
                || *at + record_header + get16(message, *at + 8) > message.size())
            {
                break;
            }

            const auto length = get16(message, *at + 8);

            if (get16(message, *at) == 1 && length == 4)
            {
                question.addresses.push_back(get32(message, *at + record_header));
            }

            at = *at + record_header + length;
        }

        question.how = (get16(message, 2) & failure) != 0 || question.addresses.empty() ? progress::refused
                                                                                        : progress::done;
    }

    // --[ Connections ]-----------------------------------------------------------------------------------------------

    void ip_stack::send_segment(
        const connection& peer,
        const uint32_t sequence,
        const uint8_t flags,
        const std::span<const uint8_t> data
    )
    {
        const auto with_options = (flags & segment_syn) != 0;
        const auto header = segment_header + (with_options ? 4 : 0);
        const auto room = whole_window - std::min<size_t>(peer.received.size(), whole_window);
        bytes segment{};

        segment.reserve(header + data.size());
        add16(segment, peer.own_port);
        add16(segment, peer.port);
        add32(segment, sequence);
        add32(segment, (flags & segment_ack) != 0 ? peer.next_wanted : 0);
        segment.push_back(static_cast<uint8_t>(header / 4 << 4));
        segment.push_back(flags);
        add16(segment, static_cast<uint16_t>(room));
        add32(segment, 0);

        if (with_options)
        {
            add16(segment, 0x0204);
            add16(segment, static_cast<uint16_t>(largest_segment));
        }

        add(segment, data);

        const auto from = this->settings_.address;

        set16(
            segment,
            16,
            static_cast<uint16_t>(
                ~folded(sum_of_ends(from, peer.address, protocol_tcp, segment.size()) + sum_of(segment))
            )
        );

        this->send_packet(from, peer.address, protocol_tcp, segment);
    }

    uint32_t ip_stack::connect(const uint32_t address, const uint16_t port, const uint16_t own_port, const uint64_t now)
    {
        constexpr uint32_t between_connections = 0x10000;

        this->now_ = now;

        const auto own = own_port != 0 ? own_port : this->free_port();
        const auto id = ++this->last_number_;
        auto& peer = this->connections_[id];

        peer = {
            .address = address,
            .port = port,
            .own_port = own,
            .first_unconfirmed = id * between_connections,
            .peers_largest_segment = assumed_largest_segment,
            .tries = 1,
            .again_at = now + second,
        };

        this->send_segment(peer, peer.first_unconfirmed, segment_syn, {});

        return id;
    }

    ip_stack::connection* ip_stack::find_connection(const uint32_t id)
    {
        const auto found = this->connections_.find(id);
        return found != this->connections_.end() ? &found->second : nullptr;
    }

    void ip_stack::end_connection(connection& peer, const connection_state state)
    {
        peer.state = state;
        peer.unconfirmed.clear();
        peer.sent = 0;
        peer.again_at = 0;
    }

    void ip_stack::send(const uint32_t id, const std::span<const uint8_t> data, const uint64_t now)
    {
        this->now_ = now;

        auto* peer = this->find_connection(id);

        if (peer != nullptr && !peer->finishing)
        {
            add(peer->unconfirmed, data);
            this->send_waiting(*peer);
        }
    }

    void ip_stack::finish(const uint32_t id, const uint64_t now)
    {
        this->now_ = now;

        auto* peer = this->find_connection(id);

        if (peer != nullptr && !peer->finishing)
        {
            peer->finishing = true;
            this->send_waiting(*peer);
        }
    }

    void ip_stack::abort(const uint32_t id, const uint64_t now)
    {
        this->now_ = now;

        if (auto* peer = this->find_connection(id))
        {
            const auto is_there = peer->state == connection_state::open
                || peer->state == connection_state::peer_finished;

            if (is_there && !(peer->finished && peer->state == connection_state::peer_finished))
            {
                this->send_segment(*peer, peer->first_unconfirmed + peer->sent, segment_rst | segment_ack, {});
            }

            this->connections_.erase(id);
        }
    }

    std::vector<uint8_t> ip_stack::receive(const uint32_t id, const size_t most, const uint64_t now)
    {
        this->now_ = now;

        auto* peer = this->find_connection(id);

        if (peer == nullptr || peer->received.empty())
        {
            return {};
        }

        const auto had_room = peer->received.size() + largest_segment <= whole_window;
        const auto end = peer->received.begin() + static_cast<std::ptrdiff_t>(std::min(most, peer->received.size()));
        std::vector<uint8_t> data(peer->received.begin(), end);

        peer->received.erase(peer->received.begin(), end);

        if (!had_room && peer->state == connection_state::open)
        {
            this->send_segment(*peer, peer->first_unconfirmed + peer->sent, segment_ack, {});
        }

        return data;
    }

    // What the other side has room for, and the end behind the last of it.
    void ip_stack::send_waiting(connection& peer)
    {
        if (peer.state != connection_state::open && peer.state != connection_state::peer_finished)
        {
            return;
        }

        const auto whole = static_cast<uint32_t>(peer.unconfirmed.size());

        while (peer.sent < whole && peer.sent < peer.window)
        {
            const auto count = std::min({peer.window - peer.sent, whole - peer.sent, peer.peers_largest_segment});
            const auto is_last = peer.sent + count == whole;

            this->send_segment(
                peer,
                peer.first_unconfirmed + peer.sent,
                static_cast<uint8_t>(segment_ack | (is_last ? segment_psh : 0)),
                std::span{peer.unconfirmed}.subspan(peer.sent, count)
            );

            peer.sent += count;
        }

        if (peer.finishing && !peer.finished && peer.sent == whole)
        {
            this->send_segment(peer, peer.first_unconfirmed + whole, segment_fin | segment_ack, {});
            ++peer.sent;
        }

        if (peer.again_at == 0 && (peer.sent != 0 || whole != 0))
        {
            peer.tries = 0;
            peer.again_at = this->now_ + second;
        }
    }

    void ip_stack::confirm(connection& peer, const uint32_t confirmed)
    {
        const auto count = confirmed - peer.first_unconfirmed;

        if (count == 0 || count > peer.sent)
        {
            return;
        }

        const auto of_data = std::min<size_t>(count, peer.unconfirmed.size());
        peer.finished |= count > of_data;

        peer.unconfirmed.erase(
            peer.unconfirmed.begin(), peer.unconfirmed.begin() + static_cast<std::ptrdiff_t>(of_data)
        );

        peer.first_unconfirmed = confirmed;
        peer.sent -= count;
        peer.tries = 0;
        peer.again_at = peer.sent != 0 || !peer.unconfirmed.empty() ? this->now_ + second : 0;

        if (peer.finished && peer.state == connection_state::peer_finished)
        {
            this->end_connection(peer, connection_state::closed);
        }
    }

    void ip_stack::take_segment(const uint32_t from, const std::span<const uint8_t> body)
    {
        if (body.size() < segment_header
            || folded(sum_of_ends(from, this->settings_.address, protocol_tcp, body.size()) + sum_of(body)) != 0xFFFF)
        {
            return;
        }

        const auto header = size_t{4} * (body[12] >> 4);

        if (header < segment_header || header > body.size())
        {
            return;
        }

        const auto found = std::ranges::find_if(this->connections_, [&](const auto& entry) {
            return entry.second.address == from && entry.second.port == get16(body, 0)
                && entry.second.own_port == get16(body, 2);
        });

        if (found == this->connections_.end())
        {
            return;
        }

        auto& peer = found->second;
        const auto sequence = get32(body, 4);
        const auto confirmed = get32(body, 8);
        const auto flags = body[13];
        const auto data = body.subspan(header);

        if (peer.state == connection_state::opening)
        {
            const auto confirms = (flags & segment_ack) != 0 && confirmed == peer.first_unconfirmed + 1;

            if (confirms && (flags & segment_rst) != 0)
            {
                this->end_connection(peer, connection_state::refused);
            }
            else if (confirms && (flags & segment_syn) != 0)
            {
                for (auto at = segment_header; at + 1 < header && body[at] != 0;
                     at += body[at] == 1 ? 1 : std::max<size_t>(body[at + 1], 2))
                {
                    if (body[at] == 2 && body[at + 1] == 4 && at + 4 <= header)
                    {
                        peer.peers_largest_segment = std::clamp<uint32_t>(get16(body, at + 2), 64, largest_segment);
                    }
                }

                peer.state = connection_state::open;
                peer.first_unconfirmed = confirmed;
                peer.next_wanted = sequence + 1;
                peer.window = get16(body, 14);
                peer.again_at = 0;

                this->send_segment(peer, peer.first_unconfirmed, segment_ack, {});
                this->send_waiting(peer);
            }

            return;
        }

        if (peer.state != connection_state::open && peer.state != connection_state::peer_finished)
        {
            return;
        }

        if ((flags & segment_rst) != 0)
        {
            if (sequence == peer.next_wanted)
            {
                this->end_connection(peer, connection_state::reset);
            }

            return;
        }

        if ((flags & segment_ack) != 0)
        {
            peer.window = get16(body, 14);
            this->confirm(peer, confirmed);
        }

        const auto old = peer.next_wanted - sequence;
        const auto is_next = !is_before(peer.next_wanted, sequence) && old <= data.size();
        const auto has_room = peer.received.size() + data.size() <= whole_window;

        if (peer.state == connection_state::open && is_next && has_room)
        {
            add(peer.received, data.subspan(old));
            peer.next_wanted += static_cast<uint32_t>(data.size() - old);

            if ((flags & segment_fin) != 0)
            {
                ++peer.next_wanted;
                peer.state = connection_state::peer_finished;

                if (peer.finished)
                {
                    this->end_connection(peer, connection_state::closed);
                }
            }
        }

        // Whatever takes room in the other side's count is confirmed, also when it came a second time or too early.
        if (!data.empty() || (flags & segment_fin) != 0)
        {
            this->send_segment(peer, peer.first_unconfirmed + peer.sent, segment_ack, {});
        }

        this->send_waiting(peer);
    }

    // --[ What is asked again ]---------------------------------------------------------------------------------------

    std::optional<uint64_t> ip_stack::next_event() const
    {
        std::optional<uint64_t> next{};

        const auto at = [&next](const uint64_t time) {
            next = time != 0 ? std::min(next.value_or(time), time) : next;
        };

        for (const auto& [address, waiting] : this->waiting_)
        {
            at(waiting.tries > most_questions ? 0 : waiting.again_at);
        }

        at(this->lease_.waits_for != 0 ? this->lease_.again_at : 0);

        for (const auto& [id, asked] : this->questions_)
        {
            at(asked.how == progress::under_way ? asked.again_at : 0);
        }

        for (const auto& [id, peer] : this->connections_)
        {
            at(peer.again_at);
        }

        return next;
    }

    void ip_stack::service(const uint64_t now)
    {
        this->now_ = now;

        for (auto& [address, waiting] : this->waiting_)
        {
            if (waiting.tries > most_questions || waiting.again_at > now)
            {
                continue;
            }

            waiting.again_at = now + second;

            if (++waiting.tries > most_questions)
            {
                waiting.packets.clear();
                continue;
            }

            this->ask_for_card(address);
        }

        if (auto& asked = this->lease_; asked.waits_for != 0 && asked.again_at <= now)
        {
            if (asked.tries >= most_questions)
            {
                asked.how = progress::timed_out;
                asked.waits_for = 0;
            }
            else
            {
                this->send_lease_message();
            }
        }

        for (auto& [id, asked] : this->questions_)
        {
            if (asked.how != progress::under_way || asked.again_at > now)
            {
                continue;
            }

            if (asked.tries >= most_questions)
            {
                asked.how = progress::timed_out;
                continue;
            }

            this->send_name_question(asked);
        }

        for (auto& [id, peer] : this->connections_)
        {
            if (peer.again_at == 0 || peer.again_at > now)
            {
                continue;
            }

            if (++peer.tries > most_resends)
            {
                this->end_connection(peer, connection_state::timed_out);
                continue;
            }

            peer.again_at = now + patience(peer.tries);

            if (peer.state == connection_state::opening)
            {
                this->send_segment(peer, peer.first_unconfirmed, segment_syn, {});
                continue;
            }

            peer.sent = 0;

            if (peer.window == 0 && !peer.unconfirmed.empty())
            {
                // One byte asks a window that is closed whether it is open again.
                this->send_segment(peer, peer.first_unconfirmed, segment_ack, std::span{peer.unconfirmed}.first(1));
                peer.sent = 1;
            }

            this->send_waiting(peer);
        }
    }

    // --[ States ]----------------------------------------------------------------------------------------------------

    void ip_stack::serialize(utils::buffer_serializer& buffer) const
    {
        archive::write(
            buffer,
            std::tie(
                this->card_,
                this->settings_,
                this->reception_,
                this->now_,
                this->identification_,
                this->time_to_live_,
                this->type_of_service_,
                this->last_number_,
                this->neighbours_,
                this->waiting_,
                this->lease_,
                this->questions_,
                this->ports_,
                this->connections_
            )
        );
    }

    void ip_stack::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = std::tie(
            this->card_,
            this->settings_,
            this->reception_,
            this->now_,
            this->identification_,
            this->time_to_live_,
            this->type_of_service_,
            this->last_number_,
            this->neighbours_,
            this->waiting_,
            this->lease_,
            this->questions_,
            this->ports_,
            this->connections_
        );

        archive::read(buffer, members);
    }
}
