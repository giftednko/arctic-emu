#include "uefi_lan.hpp"

#include "uefi_archive.hpp"

#include <algorithm>
#include <cctype>
#include <ranges>

// What is on the other end of the cable, as the documents of these protocols have it: Ethernet and ARP (RFC 826), IPv4
// (RFC 791), ICMP (RFC 792), UDP (RFC 768), DHCP (RFC 2131 and 2132), DNS (RFC 1035), NTP (RFC 5905), TCP (RFC 9293) and
// HTTP (RFC 9110 and 9112).

namespace sogen::uefi
{
    namespace
    {
        using bytes = std::vector<uint8_t>;

        constexpr uint16_t type_ipv4 = 0x0800;
        constexpr uint16_t type_arp = 0x0806;
        constexpr hardware_address everybody{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
        constexpr uint32_t broadcast = 0xFFFFFFFF;

        constexpr uint8_t icmp = 1;
        constexpr uint8_t tcp = 6;
        constexpr uint8_t udp = 17;

        constexpr uint16_t name_port = 53;
        constexpr uint16_t address_server_port = 67;
        constexpr uint16_t address_client_port = 68;
        constexpr uint16_t page_port = 80;
        constexpr uint16_t time_port = 123;

        constexpr size_t frame_header = 14;
        constexpr size_t smallest_frame = 60;
        constexpr size_t largest_packet = 1500;
        constexpr size_t packet_header = 20;
        constexpr size_t datagram_header = 8;
        constexpr size_t segment_header = 20;

        constexpr uint64_t second = 1'000'000'000;
        // From one end of the cable to the other and back.
        constexpr uint64_t travel_time = 100'000;

        constexpr uint8_t segment_fin = 0x01;
        constexpr uint8_t segment_syn = 0x02;
        constexpr uint8_t segment_rst = 0x04;
        constexpr uint8_t segment_psh = 0x08;
        constexpr uint8_t segment_ack = 0x10;

        constexpr uint32_t our_window = 0xFFFF;
        constexpr uint32_t our_largest_segment = largest_packet - packet_header - segment_header;
        constexpr uint32_t assumed_largest_segment = 536;
        constexpr uint32_t most_resends = 8;
        constexpr size_t most_connections = 0x1000;
        constexpr size_t most_names = 0x10000;
        constexpr size_t largest_request = 0x100000;

        // The addresses that are kept for trials of networks and are nobody's (RFC 2544): the names get theirs from them.
        constexpr uint32_t first_named_address = 0xC6120001;

        // The name by which a Windows asks whether its name server is one of the Internet, and the answer it knows.
        constexpr std::string_view known_name = "dns.msftncsi.com";
        constexpr uint32_t known_address = 0x836BFFFF;

        uint16_t get16(const std::span<const uint8_t> data, const size_t offset)
        {
            return static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]);
        }

        uint32_t get32(const std::span<const uint8_t> data, const size_t offset)
        {
            return (uint32_t{get16(data, offset)} << 16) | get16(data, offset + 2);
        }

        void add16(bytes& data, const uint16_t value)
        {
            data.push_back(static_cast<uint8_t>(value >> 8));
            data.push_back(static_cast<uint8_t>(value));
        }

        void add32(bytes& data, const uint32_t value)
        {
            add16(data, static_cast<uint16_t>(value >> 16));
            add16(data, static_cast<uint16_t>(value));
        }

        void add(bytes& data, const std::span<const uint8_t> more)
        {
            data.insert(data.end(), more.begin(), more.end());
        }

        void add(bytes& data, const std::string_view text)
        {
            data.insert(data.end(), text.begin(), text.end());
        }

        void set16(bytes& data, const size_t offset, const uint16_t value)
        {
            data[offset] = static_cast<uint8_t>(value >> 8);
            data[offset + 1] = static_cast<uint8_t>(value);
        }

        uint32_t sum_of(const std::span<const uint8_t> data)
        {
            uint32_t sum{};
            for (size_t i = 0; i < data.size(); ++i)
            {
                sum += (i & 1) != 0 ? data[i] : uint32_t{data[i]} << 8;
            }
            return sum;
        }

        uint16_t folded(uint32_t sum)
        {
            while ((sum >> 16) != 0)
            {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            return static_cast<uint16_t>(sum);
        }

        // The sum over what a datagram and a segment take from their packet's header.
        uint32_t sum_of_ends(const uint32_t from, const uint32_t to, const uint8_t protocol, const size_t length)
        {
            return (from >> 16) + (from & 0xFFFF) + (to >> 16) + (to & 0xFFFF) + protocol + static_cast<uint32_t>(length);
        }

        std::string address_text(const uint32_t address)
        {
            return std::to_string(address >> 24) + "." + std::to_string((address >> 16) & 0xFF) + "." +
                   std::to_string((address >> 8) & 0xFF) + "." + std::to_string(address & 0xFF);
        }

        bool is_near(const uint32_t address)
        {
            return (address & virtual_lan::mask) == (virtual_lan::router & virtual_lan::mask);
        }

        bool is_for_many(const uint32_t address)
        {
            return address >= 0xE0000000 || address == (virtual_lan::router | ~virtual_lan::mask);
        }

        bool is_ours(const uint32_t address)
        {
            return address == virtual_lan::router || address == virtual_lan::name_server || (!is_near(address) && !is_for_many(address));
        }

        std::string lower(std::string text)
        {
            std::ranges::transform(text, text.begin(), [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return text;
        }

        std::string_view trimmed(std::string_view text)
        {
            while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
            {
                text.remove_prefix(1);
            }
            while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
            {
                text.remove_suffix(1);
            }
            return text;
        }

        // The value of a field of a request's head, whose lines end in CR LF.
        std::string field_of(const std::string_view head, const std::string_view name)
        {
            size_t line = head.find("\r\n");
            while (line != std::string_view::npos && line + 2 < head.size())
            {
                const auto begin = line + 2;
                line = head.find("\r\n", begin);
                const auto text = head.substr(begin, line == std::string_view::npos ? line : line - begin);
                const auto colon = text.find(':');
                if (colon != std::string_view::npos && lower(std::string{text.substr(0, colon)}) == name)
                {
                    return std::string{trimmed(text.substr(colon + 1))};
                }
            }
            return {};
        }

        // What a program asked for goes into the log, where only what can be read of it belongs.
        std::string readable(const std::string_view text)
        {
            constexpr size_t most = 200;
            std::string result{};
            for (const auto c : text.substr(0, most))
            {
                result.push_back(c > 0x20 && c < 0x7F ? c : '?');
            }
            return result;
        }
    }

    std::optional<std::vector<uint8_t>> known_page(const std::string_view server, const std::string_view path)
    {
        const auto page = [](const std::string_view text) { return std::vector<uint8_t>(text.begin(), text.end()); };
        if (server == "www.msftconnecttest.com" && path == "/connecttest.txt")
        {
            return page("Microsoft Connect Test");
        }
        if (server == "www.msftncsi.com" && path == "/ncsi.txt")
        {
            return page("Microsoft NCSI");
        }
        return std::nullopt;
    }

    virtual_lan::virtual_lan(host callbacks)
        : host_(std::move(callbacks))
    {
    }

    void virtual_lan::log(const std::string& text) const
    {
        if (this->host_.log)
        {
            this->host_.log(text);
        }
    }

    void virtual_lan::log_once(const std::string& text)
    {
        constexpr size_t most = 0x1000;
        if (this->said_.size() < most && this->said_.insert(text).second)
        {
            this->log(text);
        }
    }

    std::string virtual_lan::name_of(const uint32_t address) const
    {
        const auto found = std::ranges::find_if(this->names_, [&](const auto& entry) { return entry.second == address; });
        return found == this->names_.end() ? address_text(address) : found->first;
    }

    std::optional<uint32_t> virtual_lan::address_of(const std::string& name)
    {
        if (name == known_name)
        {
            return known_address;
        }
        // A name without a domain is one of the machine's own network, and so is the proxy it looks for there by itself.
        if (name.find('.') == std::string::npos || name.starts_with("wpad.") || name.ends_with(".local") || name.ends_with(".arpa"))
        {
            return std::nullopt;
        }
        const auto known = this->names_.find(name);
        if (known != this->names_.end())
        {
            return known->second;
        }
        if (this->names_.size() >= most_names)
        {
            return std::nullopt;
        }
        const auto address = first_named_address + static_cast<uint32_t>(this->names_.size());
        this->names_.emplace(name, address);
        return address;
    }

    // --[ Frames and packets ]----------------------------------------------------------------------------------------

    std::optional<uint64_t> virtual_lan::next_frame() const
    {
        return this->frames_.empty() ? std::nullopt : std::optional{this->frames_.front().first};
    }

    std::vector<uint8_t> virtual_lan::pop_frame()
    {
        auto frame = std::move(this->frames_.front().second);
        this->frames_.pop_front();
        return frame;
    }

    void virtual_lan::send_frame(const hardware_address& to, const uint16_t type, const std::span<const uint8_t> body)
    {
        bytes frame{};
        frame.reserve(std::max(frame_header + body.size(), smallest_frame));
        add(frame, to);
        add(frame, router_card);
        add16(frame, type);
        add(frame, body);
        frame.resize(std::max(frame.size(), smallest_frame));
        this->frames_.emplace_back(this->now_ + travel_time, std::move(frame));
    }

    void virtual_lan::send_packet(const hardware_address& card, const uint32_t from, const uint32_t to, const uint8_t protocol,
                                  const std::span<const uint8_t> body)
    {
        constexpr uint16_t whole_packet = 0x4000;
        constexpr uint8_t time_to_live = 64;
        bytes packet{0x45, 0x00};
        packet.reserve(packet_header + body.size());
        add16(packet, static_cast<uint16_t>(packet_header + body.size()));
        add16(packet, ++this->identification_);
        add16(packet, whole_packet);
        packet.push_back(time_to_live);
        packet.push_back(protocol);
        add16(packet, 0);
        add32(packet, from);
        add32(packet, to);
        set16(packet, 10, static_cast<uint16_t>(~folded(sum_of(packet))));
        add(packet, body);
        this->send_frame(card, type_ipv4, packet);
    }

    void virtual_lan::take(const std::span<const uint8_t> frame, const uint64_t now)
    {
        this->now_ = std::max(this->now_, now);
        if (frame.size() < frame_header)
        {
            return;
        }
        if (frame.size() > frame_header + largest_packet)
        {
            this->log_once("a frame of " + std::to_string(frame.size()) + " bytes is longer than the network takes");
            return;
        }

        hardware_address to{};
        hardware_address from{};
        std::ranges::copy(frame.first(to.size()), to.begin());
        std::ranges::copy(frame.subspan(to.size(), from.size()), from.begin());
        if (to != router_card && (to[0] & 1) == 0)
        {
            return;
        }

        const auto body = frame.subspan(frame_header);
        switch (get16(frame, 12))
        {
        case type_arp:
            this->take_address_question(body);
            break;
        case type_ipv4:
            this->take_packet(from, body);
            break;
        default:
            break;
        }
    }

    void virtual_lan::take_address_question(const std::span<const uint8_t> body)
    {
        constexpr size_t length = 28;
        constexpr uint16_t ethernet = 1;
        constexpr uint16_t question = 1;
        constexpr uint16_t answer = 2;
        if (body.size() < length || get16(body, 0) != ethernet || get16(body, 2) != type_ipv4 || body[4] != 6 || body[5] != 4 ||
            get16(body, 6) != question)
        {
            return;
        }
        const auto wanted = get32(body, 24);
        if (wanted != router && wanted != name_server)
        {
            return;
        }

        hardware_address asker{};
        std::ranges::copy(body.subspan(8, asker.size()), asker.begin());
        bytes reply{};
        add16(reply, ethernet);
        add16(reply, type_ipv4);
        reply.push_back(6);
        reply.push_back(4);
        add16(reply, answer);
        add(reply, router_card);
        add32(reply, wanted);
        add(reply, asker);
        add32(reply, get32(body, 14));
        this->send_frame(asker, type_arp, reply);
    }

    void virtual_lan::take_packet(const hardware_address& card, const std::span<const uint8_t> body)
    {
        if (body.size() < packet_header || (body[0] >> 4) != 4)
        {
            return;
        }
        const auto header = static_cast<size_t>(body[0] & 0xF) * 4;
        const auto length = static_cast<size_t>(get16(body, 2));
        if (header < packet_header || length < header || length > body.size())
        {
            return;
        }
        if (folded(sum_of(body.first(header))) != 0xFFFF)
        {
            this->log_once("a packet whose header has a wrong checksum is thrown away");
            return;
        }
        constexpr uint16_t more_and_offset = 0x3FFF;
        if ((get16(body, 6) & more_and_offset) != 0)
        {
            this->log_once("a packet in pieces is thrown away: the network puts none together");
            return;
        }

        const packet asked{.from_card = card,
                           .from = get32(body, 12),
                           .to = get32(body, 16),
                           .protocol = body[9],
                           .body = body.subspan(header, length - header),
                           .whole = body.first(length)};
        const auto with_ends = [&] {
            return folded(sum_of_ends(asked.from, asked.to, asked.protocol, asked.body.size()) + sum_of(asked.body));
        };
        switch (asked.protocol)
        {
        case icmp:
            if (asked.body.size() >= 8 && folded(sum_of(asked.body)) == 0xFFFF)
            {
                this->take_echo(asked);
            }
            break;
        case udp:
            if (asked.body.size() < datagram_header || get16(asked.body, 4) < datagram_header || get16(asked.body, 4) > asked.body.size())
            {
                break;
            }
            if (get16(asked.body, 6) != 0 && with_ends() != 0xFFFF)
            {
                this->log_once("a datagram with a wrong checksum is thrown away");
                break;
            }
            this->take_datagram(asked);
            break;
        case tcp:
            if (asked.body.size() < segment_header || !is_ours(asked.to))
            {
                break;
            }
            if (with_ends() != 0xFFFF)
            {
                this->log_once("a segment with a wrong checksum is thrown away");
                break;
            }
            this->take_segment(asked);
            break;
        default:
            break;
        }
    }

    void virtual_lan::take_echo(const packet& asked)
    {
        constexpr uint8_t echo = 8;
        if (asked.body[0] != echo || !is_ours(asked.to))
        {
            return;
        }
        this->log_once(this->name_of(asked.to) + " answers an echo");
        bytes reply(asked.body.begin(), asked.body.end());
        reply[0] = 0;
        set16(reply, 2, 0);
        set16(reply, 2, static_cast<uint16_t>(~folded(sum_of(reply))));
        this->send_packet(asked.from_card, asked.to, asked.from, icmp, reply);
    }

    // --[ Datagrams ]---------------------------------------------------------------------------------------------------

    void virtual_lan::send_datagram(const packet& asked, const std::span<const uint8_t> data)
    {
        bytes reply{};
        add16(reply, get16(asked.body, 2));
        add16(reply, get16(asked.body, 0));
        add16(reply, static_cast<uint16_t>(datagram_header + data.size()));
        add16(reply, 0);
        add(reply, data);
        const auto sum = static_cast<uint16_t>(~folded(sum_of_ends(asked.to, asked.from, udp, reply.size()) + sum_of(reply)));
        set16(reply, 6, sum == 0 ? 0xFFFF : sum);
        this->send_packet(asked.from_card, asked.to, asked.from, udp, reply);
    }

    void virtual_lan::take_datagram(const packet& asked)
    {
        const auto port = get16(asked.body, 2);
        const auto data = asked.body.subspan(datagram_header, get16(asked.body, 4) - datagram_header);
        if (port == address_server_port)
        {
            this->hand_out_address(asked, data);
        }
        else if (!is_ours(asked.to) || asked.from == 0)
        {
            return;
        }
        else if (port == name_port)
        {
            this->answer_name(asked, data);
        }
        else if (port == time_port)
        {
            this->answer_time(asked, data);
        }
        else
        {
            this->refuse_datagram(asked);
        }
    }

    void virtual_lan::refuse_datagram(const packet& asked)
    {
        constexpr uint8_t unreachable = 3;
        constexpr uint8_t port_unreachable = 3;
        this->log_once("nobody takes datagrams at port " + std::to_string(get16(asked.body, 2)) + " of " + this->name_of(asked.to));
        bytes reply{unreachable, port_unreachable, 0, 0, 0, 0, 0, 0};
        const auto header = asked.whole.size() - asked.body.size();
        add(reply, asked.whole.first(header + datagram_header));
        set16(reply, 2, static_cast<uint16_t>(~folded(sum_of(reply))));
        this->send_packet(asked.from_card, asked.to, asked.from, icmp, reply);
    }

    void virtual_lan::hand_out_address(const packet& asked, const std::span<const uint8_t> message)
    {
        constexpr size_t fixed = 236;
        constexpr uint32_t cookie = 0x63825363;
        constexpr uint32_t lease = 86400;

        enum option : uint8_t
        {
            subnet_mask = 1,
            routers = 3,
            name_servers = 6,
            wanted_address = 50,
            lease_time = 51,
            kind_of_message = 53,
            server = 54,
            end = 255,
        };

        enum kind : uint8_t
        {
            discover = 1,
            offer = 2,
            request = 3,
            confirm = 5,
            refuse = 6,
            inform = 8,
        };

        if (message.size() < fixed + 4 || message[0] != 1 || message[1] != 1 || message[2] != 6 || get32(message, fixed) != cookie)
        {
            return;
        }
        uint8_t kind_asked{};
        std::optional<uint32_t> wanted{};
        std::optional<uint32_t> server_asked{};
        for (size_t at = fixed + 4; at < message.size() && message[at] != end;)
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
            const auto value = message.subspan(at + 2, message[at + 1]);
            if (message[at] == kind_of_message && value.size() == 1)
            {
                kind_asked = value[0];
            }
            else if (message[at] == wanted_address && value.size() == 4)
            {
                wanted = get32(value, 0);
            }
            else if (message[at] == server && value.size() == 4)
            {
                server_asked = get32(value, 0);
            }
            at += 2 + value.size();
        }

        const auto address_now = get32(message, 12);
        uint8_t kind_answered{};
        if (kind_asked == discover)
        {
            kind_answered = offer;
        }
        else if (kind_asked == request)
        {
            if (server_asked && *server_asked != router)
            {
                return;
            }
            const auto asked_for = wanted.value_or(address_now);
            kind_answered = asked_for == machine ? confirm : refuse;
        }
        else if (kind_asked == inform)
        {
            kind_answered = confirm;
        }
        else
        {
            return;
        }

        const auto gives_address = kind_answered != refuse && kind_asked != inform;
        bytes reply(message.begin(), message.begin() + fixed + 4);
        reply[0] = 2;
        reply[3] = 0;
        std::fill(reply.begin() + 8, reply.begin() + 10, uint8_t{0});
        std::fill(reply.begin() + 16, reply.begin() + 28, uint8_t{0});
        std::fill(reply.begin() + 44, reply.begin() + fixed, uint8_t{0});
        if (gives_address)
        {
            set16(reply, 16, static_cast<uint16_t>(machine >> 16));
            set16(reply, 18, static_cast<uint16_t>(machine & 0xFFFF));
        }
        if (kind_answered == refuse)
        {
            std::fill(reply.begin() + 12, reply.begin() + 16, uint8_t{0});
        }
        add(reply, std::initializer_list<uint8_t>{kind_of_message, 1, kind_answered, server, 4});
        add32(reply, router);
        const auto add_address = [&](const option which, const uint32_t value) {
            reply.push_back(which);
            reply.push_back(4);
            add32(reply, value);
        };
        if (gives_address)
        {
            add_address(lease_time, lease);
        }
        if (kind_answered != refuse)
        {
            add_address(subnet_mask, mask);
            add_address(routers, router);
            add_address(name_servers, name_server);
        }
        reply.push_back(end);
        constexpr size_t smallest_message = 300;
        reply.resize(std::max(reply.size(), smallest_message));

        // Who has no address yet hears what is sent to everybody, or to the card if it said that is enough.
        const auto has_address = address_now != 0 && kind_answered != refuse;
        const auto to_everybody = !has_address && ((message[10] & 0x80) != 0 || kind_answered == refuse);
        packet as_asked = asked;
        as_asked.from = has_address ? address_now : (to_everybody ? broadcast : machine);
        as_asked.to = router;
        if (to_everybody)
        {
            as_asked.from_card = everybody;
        }
        else
        {
            std::ranges::copy(message.subspan(28, as_asked.from_card.size()), as_asked.from_card.begin());
        }
        bytes ports{};
        add16(ports, address_client_port);
        add16(ports, address_server_port);
        as_asked.body = ports;
        if (kind_answered == confirm)
        {
            this->log("the machine has the address " + address_text(has_address ? address_now : machine));
        }
        this->send_datagram(as_asked, reply);
    }

    void virtual_lan::answer_name(const packet& asked, const std::span<const uint8_t> question)
    {
        constexpr size_t header = 12;
        constexpr uint16_t type_address = 1;
        constexpr uint16_t type_any = 255;
        constexpr uint16_t internet = 1;
        constexpr uint8_t no_such_name = 3;
        constexpr uint32_t time_to_live = 300;
        if (question.size() < header || (question[2] & 0xF8) != 0 || get16(question, 4) != 1)
        {
            return;
        }

        std::string name{};
        size_t at = header;
        while (at < question.size() && question[at] != 0)
        {
            const size_t length = question[at];
            if (length > 63 || at + 1 + length >= question.size())
            {
                return;
            }
            name += name.empty() ? "" : ".";
            name.append(question.begin() + static_cast<std::ptrdiff_t>(at + 1),
                        question.begin() + static_cast<std::ptrdiff_t>(at + 1 + length));
            at += 1 + length;
        }
        if (at + 5 > question.size() || name.size() > 253)
        {
            return;
        }
        const auto type = get16(question, at + 1);
        const auto of_internet = get16(question, at + 3) == internet;
        name = lower(std::move(name));
        const auto address = of_internet ? this->address_of(name) : std::nullopt;
        const auto has_answer = address && (type == type_address || type == type_any);

        // The question again, and the address behind it.
        bytes reply(question.begin(), question.begin() + static_cast<std::ptrdiff_t>(at + 5));
        reply[2] = static_cast<uint8_t>(0x80 | (question[2] & 0x01));
        reply[3] = static_cast<uint8_t>(0x80 | (address ? 0 : no_such_name));
        set16(reply, 6, has_answer ? 1 : 0);
        set16(reply, 8, 0);
        set16(reply, 10, 0);
        if (has_answer)
        {
            add16(reply, 0xC000 | header);
            add16(reply, type_address);
            add16(reply, internet);
            add32(reply, time_to_live);
            add16(reply, 4);
            add32(reply, *address);
        }
        this->log_once("the name " + readable(name) + (address ? " is " + address_text(*address) : " is not there"));
        this->send_datagram(asked, reply);
    }

    void virtual_lan::answer_time(const packet& asked, const std::span<const uint8_t> question)
    {
        constexpr size_t length = 48;
        constexpr uint8_t client = 3;
        constexpr uint8_t server = 4;
        constexpr uint64_t from_1900_to_1970 = 2208988800;
        if (question.size() < length || (question[0] & 7) != client || !this->host_.time_of_day)
        {
            return;
        }
        const auto now = this->host_.time_of_day(this->now_);
        const auto seconds = static_cast<uint32_t>(now / second + from_1900_to_1970);
        const auto fraction = static_cast<uint32_t>(((now % second) << 32) / second);

        // A clock of the second row that goes by one of the first, and is right to a millisecond.
        constexpr uint8_t second_row = 2;
        constexpr uint8_t microsecond = 0xEC;
        constexpr uint32_t millisecond = 0x42;
        bytes reply{static_cast<uint8_t>((question[0] & 0x38) | server), second_row, question[2], microsecond};
        add32(reply, millisecond);
        add32(reply, millisecond);
        add32(reply, first_named_address);
        add32(reply, seconds);
        add32(reply, 0);
        add(reply, question.subspan(40, 8));
        for (size_t i = 0; i < 2; ++i)
        {
            add32(reply, seconds);
            add32(reply, fraction);
        }
        this->log_once(this->name_of(asked.to) + " tells the time");
        this->send_datagram(asked, reply);
    }

    // --[ Connections ]-------------------------------------------------------------------------------------------------

    void virtual_lan::send_segment(const connection_key& key, const connection& peer, const uint32_t sequence, const uint8_t flags,
                                   const std::span<const uint8_t> data, const bool with_options)
    {
        const auto from = key[0];
        bytes segment{};
        segment.reserve(segment_header + 4 + data.size());
        add16(segment, static_cast<uint16_t>(key[1]));
        add16(segment, static_cast<uint16_t>(key[2]));
        add32(segment, sequence);
        add32(segment, (flags & segment_ack) != 0 ? peer.next_wanted : 0);
        segment.push_back(with_options ? 0x60 : 0x50);
        segment.push_back(flags);
        add16(segment, (flags & segment_rst) != 0 ? 0 : static_cast<uint16_t>(our_window));
        add32(segment, 0);
        if (with_options)
        {
            add16(segment, 0x0204);
            add16(segment, static_cast<uint16_t>(our_largest_segment));
        }
        add(segment, data);
        set16(segment, 16, static_cast<uint16_t>(~folded(sum_of_ends(from, machine, tcp, segment.size()) + sum_of(segment))));
        this->send_packet(peer.card, from, machine, tcp, segment);
    }

    void virtual_lan::refuse_segment(const packet& asked, const connection_key& key)
    {
        const auto segment = asked.body;
        const auto flags = segment[13];
        const auto header = static_cast<size_t>(segment[12] >> 4) * 4;
        connection nobody{.card = asked.from_card};
        if ((flags & segment_ack) != 0)
        {
            this->send_segment(key, nobody, get32(segment, 8), segment_rst, {});
            return;
        }
        const auto length = segment.size() - std::min(header, segment.size());
        nobody.next_wanted =
            get32(segment, 4) + static_cast<uint32_t>(length) + ((flags & segment_syn) != 0 ? 1 : 0) + ((flags & segment_fin) != 0 ? 1 : 0);
        this->send_segment(key, nobody, 0, segment_rst | segment_ack, {});
    }

    void virtual_lan::open_connection(const packet& asked, const connection_key& key, const uint32_t sequence, const uint32_t window)
    {
        const auto segment = asked.body;
        const auto header = static_cast<size_t>(segment[12] >> 4) * 4;
        connection peer{.card = asked.from_card,
                        .next_wanted = sequence + 1,
                        // The clock of 4 microseconds that connections begin to count from.
                        .first_unconfirmed = static_cast<uint32_t>(this->now_ / 4000) + 1,
                        .largest_segment = assumed_largest_segment,
                        .window = window,
                        .resend_at = this->now_ + second};
        for (size_t at = segment_header; at < header && segment[at] != 0;)
        {
            constexpr uint8_t nothing = 1;
            constexpr uint8_t largest = 2;
            if (segment[at] == nothing)
            {
                ++at;
                continue;
            }
            if (at + 2 > header || segment[at + 1] < 2 || at + segment[at + 1] > header)
            {
                break;
            }
            if (segment[at] == largest && segment[at + 1] == 4)
            {
                peer.largest_segment = std::clamp<uint32_t>(get16(segment, at + 2), 64, our_largest_segment);
            }
            at += segment[at + 1];
        }
        this->send_segment(key, peer, peer.first_unconfirmed - 1, segment_syn | segment_ack, {}, true);
        this->connections_.insert_or_assign(key, std::move(peer));
    }

    void virtual_lan::confirm(connection& peer, const uint32_t confirmed)
    {
        const auto count = confirmed - peer.first_unconfirmed;
        if (count == 0 || count > peer.unconfirmed.size() + (peer.finishing ? 1 : 0))
        {
            return;
        }
        const auto data = std::min<size_t>(count, peer.unconfirmed.size());
        peer.unconfirmed.erase(peer.unconfirmed.begin(), peer.unconfirmed.begin() + static_cast<std::ptrdiff_t>(data));
        peer.first_unconfirmed = confirmed;
        peer.sent -= std::min(peer.sent, count);
        peer.resends = 0;
        peer.resend_at = peer.sent == 0 ? 0 : this->now_ + second;
        peer.finished = peer.finished || count > data;
    }

    void virtual_lan::take_segment(const packet& asked)
    {
        const auto segment = asked.body;
        const auto header = static_cast<size_t>(segment[12] >> 4) * 4;
        if (header < segment_header || header > segment.size())
        {
            return;
        }
        const auto port = get16(segment, 2);
        const connection_key key{asked.to, port, get16(segment, 0)};
        const auto sequence = get32(segment, 4);
        const auto confirmed = get32(segment, 8);
        const auto flags = segment[13];
        const auto window = uint32_t{get16(segment, 14)};
        auto data = segment.subspan(header);

        const auto known = this->connections_.find(key);
        if ((flags & segment_rst) != 0)
        {
            if (known != this->connections_.end())
            {
                this->connections_.erase(known);
            }
            return;
        }
        if ((flags & (segment_syn | segment_ack)) == segment_syn)
        {
            if (port != page_port || is_near(asked.to) ||
                (known == this->connections_.end() && this->connections_.size() >= most_connections))
            {
                this->log_once("nobody takes connections at port " + std::to_string(port) + " of " + this->name_of(asked.to));
                this->refuse_segment(asked, key);
                return;
            }
            if (known != this->connections_.end() && !known->second.open && known->second.next_wanted == sequence + 1)
            {
                const auto& peer = known->second;
                this->send_segment(key, peer, peer.first_unconfirmed - 1, segment_syn | segment_ack, {}, true);
                return;
            }
            this->open_connection(asked, key, sequence, window);
            return;
        }
        if (known == this->connections_.end() || (flags & segment_ack) == 0)
        {
            this->refuse_segment(asked, key);
            return;
        }

        auto& peer = known->second;
        peer.window = window;
        if (!peer.open)
        {
            if (confirmed != peer.first_unconfirmed)
            {
                this->refuse_segment(asked, key);
                return;
            }
            peer.open = true;
            peer.resend_at = 0;
            peer.resends = 0;
        }
        this->confirm(peer, confirmed);

        // What came already is left out, and what comes too early is asked for again.
        const auto ends = (flags & segment_fin) != 0;
        const auto offset = peer.next_wanted - sequence;
        const auto length = static_cast<uint32_t>(data.size()) + (ends ? 1 : 0);
        const auto is_new = !peer.peer_finished && offset < length;
        if (is_new)
        {
            data = data.subspan(std::min<size_t>(offset, data.size()));
            peer.request.append(data.begin(), data.end());
            peer.next_wanted = sequence + length;
            peer.peer_finished = ends;
        }
        if (peer.request.size() > largest_request)
        {
            this->send_segment(key, peer, peer.first_unconfirmed + peer.sent, segment_rst | segment_ack, {});
            this->connections_.erase(known);
            return;
        }
        if (is_new)
        {
            this->answer_request(key, peer);
            peer.finishing = peer.finishing || peer.peer_finished;
        }

        const auto frames = this->frames_.size();
        this->send_waiting(key, peer);
        const auto has_to_answer = length != 0 || sequence != peer.next_wanted;
        if (has_to_answer && this->frames_.size() == frames)
        {
            this->send_segment(key, peer, peer.first_unconfirmed + peer.sent, segment_ack, {});
        }
        if (peer.finished && peer.peer_finished)
        {
            this->connections_.erase(known);
        }
    }

    void virtual_lan::send_waiting(const connection_key& key, connection& peer)
    {
        const auto before = peer.sent;
        while (peer.sent < peer.unconfirmed.size())
        {
            const auto room = peer.window - std::min(peer.window, peer.sent);
            const auto left = static_cast<uint32_t>(peer.unconfirmed.size()) - peer.sent;
            const auto count = std::min({room, left, peer.largest_segment});
            if (count == 0)
            {
                break;
            }
            const auto is_last = count == left;
            const auto ends = is_last && peer.finishing;
            const auto flags = static_cast<uint8_t>(segment_ack | (is_last ? segment_psh : 0) | (ends ? segment_fin : 0));
            this->send_segment(key, peer, peer.first_unconfirmed + peer.sent, flags,
                               std::span<const uint8_t>{peer.unconfirmed}.subspan(peer.sent, count));
            peer.sent += count + (ends ? 1 : 0);
        }
        if (peer.finishing && !peer.finished && peer.sent == peer.unconfirmed.size())
        {
            this->send_segment(key, peer, peer.first_unconfirmed + peer.sent, segment_ack | segment_fin, {});
            ++peer.sent;
        }
        // A window without room is asked for again as well.
        const auto waits = peer.sent != 0 || !peer.unconfirmed.empty();
        if (waits && (peer.sent != before || peer.resend_at == 0))
        {
            peer.resend_at = this->now_ + (second << peer.resends);
        }
    }

    void virtual_lan::answer_request(const connection_key& key, connection& peer)
    {
        while (!peer.finishing)
        {
            const auto end = peer.request.find("\r\n\r\n");
            if (end == std::string::npos)
            {
                return;
            }
            const std::string head = peer.request.substr(0, end + 2);
            const auto body_field = field_of(head, "content-length");
            uint64_t body{};
            for (const auto c : body_field)
            {
                body = c >= '0' && c <= '9' && body < largest_request ? body * 10 + static_cast<uint64_t>(c - '0') : largest_request;
            }
            if (peer.request.size() - (end + 4) < body)
            {
                return;
            }
            peer.request.erase(0, end + 4 + static_cast<size_t>(body));

            const auto line = head.substr(0, head.find("\r\n"));
            const auto first = line.find(' ');
            const auto last = line.rfind(' ');
            const auto is_request = first != std::string::npos && last > first;
            const auto method = line.substr(0, first);
            const auto version = is_request ? line.substr(last + 1) : std::string{};
            auto path = is_request ? line.substr(first + 1, last - first - 1) : std::string{};
            auto server = lower(field_of(head, "host"));
            // A whole address in place of a path is how a proxy is asked.
            if (lower(path.substr(0, 7)) == "http://")
            {
                const auto slash = path.find('/', 7);
                server = lower(path.substr(7, slash == std::string::npos ? slash : slash - 7));
                path = slash == std::string::npos ? "/" : path.substr(slash);
            }
            server = server.substr(0, server.find(':'));
            if (server.empty())
            {
                server = this->name_of(key[0]);
            }

            const auto is_known = version == "HTTP/1.1" || version == "HTTP/1.0";
            const auto reads = method == "GET" || method == "HEAD";
            const auto wish = lower(field_of(head, "connection"));
            const auto closes = !is_known || wish == "close" || (version == "HTTP/1.0" && wish != "keep-alive");
            std::optional<bytes> page{};
            if (is_known && reads && this->host_.page)
            {
                page = this->host_.page(server, path);
            }
            const std::string_view status = !is_known ? "400 Bad Request" : (page ? "200 OK" : "404 Not Found");
            this->log(readable(method) + " http://" + readable(server) + readable(path) + ": " +
                      (page ? std::to_string(page->size()) + " bytes" : std::string{status}));

            std::string answer = "HTTP/1.1 " + std::string{status} + "\r\nContent-Length: " + std::to_string(page ? page->size() : 0);
            answer += page ? "\r\nContent-Type: text/plain" : "";
            answer += closes ? "\r\nConnection: close\r\n\r\n" : "\r\nConnection: keep-alive\r\n\r\n";
            add(peer.unconfirmed, answer);
            if (page && method != "HEAD")
            {
                add(peer.unconfirmed, *page);
            }
            peer.finishing = closes;
        }
    }

    std::optional<uint64_t> virtual_lan::next_event() const
    {
        std::optional<uint64_t> next{};
        for (const auto& peer : this->connections_ | std::views::values)
        {
            if (peer.resend_at != 0 && (!next || peer.resend_at < *next))
            {
                next = peer.resend_at;
            }
        }
        return next;
    }

    void virtual_lan::service(const uint64_t now)
    {
        this->now_ = std::max(this->now_, now);
        for (auto entry = this->connections_.begin(); entry != this->connections_.end();)
        {
            const auto& key = entry->first;
            auto& peer = entry->second;
            if (peer.resend_at == 0 || peer.resend_at > this->now_)
            {
                ++entry;
                continue;
            }
            if (++peer.resends > most_resends)
            {
                entry = this->connections_.erase(entry);
                continue;
            }
            peer.resend_at = this->now_ + (second << peer.resends);
            if (!peer.open)
            {
                this->send_segment(key, peer, peer.first_unconfirmed - 1, segment_syn | segment_ack, {}, true);
            }
            else
            {
                // Everything from the first byte nobody confirmed, or that byte alone where the machine has no room.
                peer.sent = 0;
                peer.window = std::max<uint32_t>(peer.window, 1);
                this->send_waiting(key, peer);
            }
            ++entry;
        }
    }

    // --[ What the network remembers ]------------------------------------------------------------------------------------

    void virtual_lan::serialize(utils::buffer_serializer& buffer) const
    {
        archive::write(buffer, std::tie(this->now_, this->identification_, this->frames_, this->names_, this->connections_, this->said_));
    }

    void virtual_lan::deserialize(utils::buffer_deserializer& buffer)
    {
        auto parts = std::tie(this->now_, this->identification_, this->frames_, this->names_, this->connections_, this->said_);
        archive::read(buffer, parts);
    }
}
