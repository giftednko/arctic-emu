#pragma once

#include <utils/serialization.hpp>

#include <array>
#include <concepts>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <vector>

namespace sogen::uefi
{
    using hardware_address = std::array<uint8_t, 6>;

    // The pages by which a Windows asks whether it is connected to the Internet, or nothing for any other.
    std::optional<std::vector<uint8_t>> known_page(std::string_view server, std::string_view path);

    // The network behind the machine's card. It is a play: a router, a server for addresses (DHCP), one for names
    // (DNS), one for the time (NTP) and one for pages (HTTP) that answers for every address there is. Nothing of it
    // reaches a network of the host, and the same questions at the same times get the same answers.
    class virtual_lan
    {
      public:
        // 10.0.2.0/24, as addresses with their highest byte first.
        static constexpr uint32_t router = 0x0A000202;
        static constexpr uint32_t name_server = 0x0A000203;
        static constexpr uint32_t machine = 0x0A00020F;
        static constexpr uint32_t mask = 0xFFFFFF00;
        static constexpr hardware_address router_card{0x02, 0x00, 0x0A, 0x00, 0x02, 0x02};

        struct host
        {
            // A line for whoever reads what a program does on the network.
            std::function<void(const std::string&)> log{};

            // The time of day in nanoseconds since 1970, at a time of the machine.
            std::function<uint64_t(uint64_t)> time_of_day{};

            // The page a server has for a path, or nothing where it has none.
            std::function<std::optional<std::vector<uint8_t>>(std::string_view server, std::string_view path)> page{};

            // The same for the files the router hands out by TFTP; without it, it has no such server.
            std::function<std::optional<std::vector<uint8_t>>(std::string_view path)> file{};

            // The file a machine that starts from the network is told to begin with.
            std::string boot_file{};
        };

        explicit virtual_lan(host callbacks);

        // A frame of the machine, without the check sequence, at a time in nanoseconds.
        void take(std::span<const uint8_t> frame, uint64_t now);

        // When there is the next frame for the machine, and that frame.
        std::optional<uint64_t> next_frame() const;
        std::vector<uint8_t> pop_frame();

        // The time has come to `now`: what nobody confirmed is sent again.
        std::optional<uint64_t> next_event() const;
        void service(uint64_t now);

        void serialize(utils::buffer_serializer& buffer) const;
        void deserialize(utils::buffer_deserializer& buffer);

      private:
        struct packet
        {
            hardware_address from_card{};
            uint32_t from{};
            uint32_t to{};
            uint8_t protocol{};
            std::span<const uint8_t> body{};

            // With its header, as an answer that it could not be delivered quotes it.
            std::span<const uint8_t> whole{};
        };

        // The server's side of a connection.
        struct connection
        {
            hardware_address card{};
            uint32_t next_wanted{};
            uint32_t first_unconfirmed{};
            uint32_t largest_segment{};
            uint32_t window{};
            uint64_t resend_at{};
            uint32_t resends{};
            bool open{};
            bool peer_finished{};
            std::string request{};

            // What is sent and not confirmed, from first_unconfirmed on, and how much of it went out. The end of the
            // connection counts as one more.
            std::vector<uint8_t> unconfirmed{};
            uint32_t sent{};

            // The server has nothing more to say, and the machine confirmed that.
            bool finishing{};
            bool finished{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, connection>)
            friend auto fields_of(T& value)
            {
                auto& [card, next_wanted, first_unconfirmed, largest_segment, window, resend_at, resends, open, peer_finished, request, unconfirmed, sent, finishing, finished] =
                    value;

                return std::tie(
                    card,
                    next_wanted,
                    first_unconfirmed,
                    largest_segment,
                    window,
                    resend_at,
                    resends,
                    open,
                    peer_finished,
                    request,
                    unconfirmed,
                    sent,
                    finishing,
                    finished
                );
            }
        };

        // A file on its way to the machine by TFTP, in blocks of which so many are sent before one is confirmed.
        struct transfer
        {
            hardware_address card{};
            uint32_t to{};
            uint16_t to_port{};
            uint32_t from{};
            uint32_t block_size{};
            uint32_t window{};

            // The answer to the options of the question, until it is confirmed as block 0.
            std::vector<uint8_t> options{};
            std::vector<uint8_t> file{};
            uint64_t confirmed{};
            uint64_t resend_at{};
            uint32_t resends{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, transfer>)
            friend auto fields_of(T& value)
            {
                auto& [card, to, to_port, from, block_size, window, options, file, confirmed, resend_at, resends] =
                    value;

                return std::tie(
                    card, to, to_port, from, block_size, window, options, file, confirmed, resend_at, resends
                );
            }
        };

        // The server's address and port, and the machine's port.
        using connection_key = std::array<uint32_t, 3>;

        host host_{};
        uint64_t now_{};
        std::deque<std::pair<uint64_t, std::vector<uint8_t>>> frames_{};
        uint16_t identification_{};

        // The names that were asked for, each with an address of its own, by which a connection is known again.
        std::map<std::string, uint32_t> names_{};
        std::map<connection_key, connection> connections_{};
        std::set<std::string> said_{};

        // By the port of the router that each goes out from.
        std::map<uint16_t, transfer> transfers_{};
        uint16_t last_transfer_{};

        void log(const std::string& text) const;
        void log_once(const std::string& text);
        std::string name_of(uint32_t address) const;
        std::optional<uint32_t> address_of(const std::string& name);

        void send_frame(const hardware_address& to, uint16_t type, std::span<const uint8_t> body);

        void send_packet(
            const hardware_address& card,
            uint32_t from,
            uint32_t to,
            uint8_t protocol,
            std::span<const uint8_t> body
        );

        void send_datagram(const packet& asked, std::span<const uint8_t> data);
        void send_datagram(const packet& asked, uint16_t from_port, std::span<const uint8_t> data);

        void take_address_question(std::span<const uint8_t> body);
        void take_packet(const hardware_address& card, std::span<const uint8_t> body);
        void take_echo(const packet& asked);
        void take_datagram(const packet& asked);
        void refuse_datagram(const packet& asked);
        void hand_out_address(const packet& asked, std::span<const uint8_t> message);
        void answer_name(const packet& asked, std::span<const uint8_t> question);
        void answer_time(const packet& asked, std::span<const uint8_t> question);

        // The files of the router (uefi_lan_files.cpp).
        // The file by its path, or as a page of the router's for who starts by HTTP.
        void name_boot_file(
            std::vector<uint8_t>& reply,
            uint8_t server_option,
            uint8_t file_option,
            bool as_page
        ) const;

        void begin_transfer(const packet& asked, std::span<const uint8_t> question);
        void go_on_with_transfer(transfer& under_way, const packet& asked, std::span<const uint8_t> message);
        void refuse_transfer(const packet& asked, uint16_t from_port, uint16_t code, std::string_view why);
        void send_blocks(uint16_t port, transfer& under_way);
        void service_transfers();

        void take_segment(const packet& asked);
        void open_connection(const packet& asked, const connection_key& key, uint32_t sequence, uint32_t window);
        void refuse_segment(const packet& asked, const connection_key& key);
        void confirm(connection& peer, uint32_t confirmed);

        void send_segment(
            const connection_key& key,
            const connection& peer,
            uint32_t sequence,
            uint8_t flags,
            std::span<const uint8_t> data,
            bool with_options = false
        );

        void send_waiting(const connection_key& key, connection& peer);
        void answer_request(const connection_key& key, connection& peer);
    };
}
