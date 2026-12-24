#pragma once

#include "uefi_lan.hpp"
#include "uefi_packets.hpp"

#include <utils/serialization.hpp>

#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <vector>

namespace sogen::uefi
{
    // The machine's side of the network as the firmware's own protocols have it: IPv4 over one card, with datagrams,
    // with connections it opens, and with the questions for an address of its own and for those of names. It has no
    // clock and no card: it is told the time in nanoseconds with everything it is asked to do, and gives its frames
    // away.
    class ip_stack
    {
      public:
        struct settings
        {
            uint32_t address{};
            uint32_t mask{};
            uint32_t router{};
            std::vector<uint32_t> name_servers{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, settings>)
            friend auto fields_of(T& value)
            {
                auto& [address, mask, router, name_servers] = value;
                return std::tie(address, mask, router, name_servers);
            }
        };

        struct datagram
        {
            uint32_t from{};
            uint32_t to{};
            uint16_t from_port{};
            uint16_t to_port{};
            std::vector<uint8_t> data{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, datagram>)
            friend auto fields_of(T& value)
            {
                auto& [from, to, from_port, to_port, data] = value;
                return std::tie(from, to, from_port, to_port, data);
            }
        };

        // A port of the machine: what came to it, and the message that its last datagram could not be delivered, as
        // ICMP has it.
        struct port
        {
            std::deque<datagram> came{};
            std::vector<uint8_t> refusal{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, port>)
            friend auto fields_of(T& value)
            {
                auto& [came, refusal] = value;
                return std::tie(came, refusal);
            }
        };

        enum class progress : uint8_t
        {
            under_way,
            done,
            // Nobody answered.
            timed_out,
            // It was answered, and the answer is no.
            refused,
        };

        // The way to an address by DHCP, with the last messages both ways as they were on the network.
        struct lease
        {
            progress how{};
            uint8_t waits_for{};
            uint32_t transaction{};
            uint32_t tries{};
            uint64_t again_at{};
            uint32_t server{};
            uint32_t seconds{};
            settings offered{};

            // The options a client adds to its questions, each with its number and its length.
            std::vector<uint8_t> further_options{};
            std::vector<uint8_t> question{};
            std::vector<uint8_t> offer{};
            std::vector<uint8_t> confirmation{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, lease>)
            friend auto fields_of(T& value)
            {
                auto& [how, waits_for, transaction, tries, again_at, server, seconds, offered, further_options, question, offer, confirmation] =
                    value;

                return std::tie(
                    how,
                    waits_for,
                    transaction,
                    tries,
                    again_at,
                    server,
                    seconds,
                    offered,
                    further_options,
                    question,
                    offer,
                    confirmation
                );
            }
        };

        struct name_question
        {
            std::string name{};
            progress how{};
            uint16_t number{};
            uint32_t tries{};
            uint64_t again_at{};
            std::vector<uint32_t> addresses{};

            // Who is asked, one after the other.
            std::vector<uint32_t> servers{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, name_question>)
            friend auto fields_of(T& value)
            {
                auto& [name, how, number, tries, again_at, addresses, servers] = value;
                return std::tie(name, how, number, tries, again_at, addresses, servers);
            }
        };

        enum class connection_state : uint8_t
        {
            opening,
            open,
            // The other side has said all it has to say.
            peer_finished,
            closed,
            refused,
            reset,
            timed_out,
        };

        struct connection
        {
            uint32_t address{};
            uint16_t port{};
            uint16_t own_port{};
            connection_state state{};
            uint32_t next_wanted{};
            uint32_t first_unconfirmed{};
            uint32_t window{};
            uint32_t peers_largest_segment{};
            uint32_t tries{};
            uint64_t again_at{};

            // What is to be sent and not confirmed, from first_unconfirmed on, and how much of it went out. The end of
            // what this side has to say counts as one more.
            std::vector<uint8_t> unconfirmed{};
            uint32_t sent{};
            bool finishing{};
            bool finished{};

            // What came and was not taken yet.
            std::vector<uint8_t> received{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, connection>)
            friend auto fields_of(T& value)
            {
                auto& [address, port, own_port, state, next_wanted, first_unconfirmed, window, peers_largest_segment, tries, again_at, unconfirmed, sent, finishing, finished, received] =
                    value;

                return std::tie(
                    address,
                    port,
                    own_port,
                    state,
                    next_wanted,
                    first_unconfirmed,
                    window,
                    peers_largest_segment,
                    tries,
                    again_at,
                    unconfirmed,
                    sent,
                    finishing,
                    finished,
                    received
                );
            }
        };

        using frame_out = std::function<void(const std::vector<uint8_t>&)>;

        explicit ip_stack(frame_out send);

        void set_card(const hardware_address& card)
        {
            this->card_ = card;
        }

        // The network it knew is forgotten with everything that was under way.
        void begin(const hardware_address& card)
        {
            auto send = std::move(this->send_);
            *this = ip_stack{std::move(send)};
            this->card_ = card;
        }

        // What is taken besides the packets for the machine and for everybody.
        struct reception
        {
            bool everything{};
            bool groups{};
            std::vector<uint32_t> further{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, reception>)
            friend auto fields_of(T& value)
            {
                auto& [everything, groups, further] = value;
                return std::tie(everything, groups, further);
            }
        };

        void also_take(reception wanted)
        {
            this->reception_ = std::move(wanted);
        }

        void configure(settings wanted)
        {
            this->settings_ = std::move(wanted);
        }

        // What stands in the header of every packet.
        void set_header(const uint8_t time_to_live, const uint8_t type_of_service)
        {
            this->time_to_live_ = time_to_live;
            this->type_of_service_ = type_of_service;
        }

        const settings& configuration() const
        {
            return this->settings_;
        }

        void take(std::span<const uint8_t> frame, uint64_t now);

        // When something is to be asked again or given up, and the time for it.
        std::optional<uint64_t> next_event() const;
        void service(uint64_t now);

        // The card of a neighbour; the question for it goes out where it is not known.
        std::optional<hardware_address> card_of(uint32_t address, uint64_t now);
        bool gave_up(uint32_t address) const;

        // The neighbour a packet for an address goes to.
        uint32_t next_hop(uint32_t address) const;

        // Packets are kept until the card of a neighbour is known.
        bool waits_for(uint32_t neighbour) const;

        const std::map<uint32_t, hardware_address>& neighbours() const
        {
            return this->neighbours_;
        }

        void ask_for_address(std::vector<uint8_t> further_options, uint64_t now);

        // The value of an option of a DHCP message, or nothing where it has none.
        static std::span<const uint8_t> option_of(std::span<const uint8_t> message, uint8_t wanted);

        const lease& address_lease() const
        {
            return this->lease_;
        }

        // Asks the servers of the settings where no others are named.
        uint32_t ask_for_name(std::string name, uint64_t now, std::vector<uint32_t> servers = {});
        const name_question* question(uint32_t id) const;

        void forget_question(uint32_t id)
        {
            this->questions_.erase(id);
        }

        // A port of the machine that datagrams are kept for: the one that is asked for, or 0 for any that is free.
        // Nothing where it is taken.
        std::optional<uint16_t> open_port(uint16_t number);

        // What comes to a port that is not open is kept at this one, where that is open.
        static constexpr uint16_t every_port = 0;

        void open_every_port()
        {
            this->ports_.try_emplace(every_port);
        }

        void close_port(uint16_t number)
        {
            this->ports_.erase(number);
        }

        // A port that nothing of the machine has.
        uint16_t free_port();
        void send_datagram(const datagram& message, uint64_t now);
        port* find_port(uint16_t number);

        uint32_t connect(uint32_t address, uint16_t port, uint16_t own_port, uint64_t now);
        connection* find_connection(uint32_t id);
        void send(uint32_t id, std::span<const uint8_t> data, uint64_t now);
        std::vector<uint8_t> receive(uint32_t id, size_t most, uint64_t now);

        // This side has nothing more to say.
        void finish(uint32_t id, uint64_t now);
        void abort(uint32_t id, uint64_t now);

        void serialize(utils::buffer_serializer& buffer) const;
        void deserialize(utils::buffer_deserializer& buffer);

      private:
        // Packets that wait for the card of the neighbour they go through.
        struct waiting_packets
        {
            uint32_t tries{};
            uint64_t again_at{};
            std::vector<std::vector<uint8_t>> packets{};

            template <typename T>
                requires(std::same_as<std::remove_const_t<T>, waiting_packets>)
            friend auto fields_of(T& value)
            {
                auto& [tries, again_at, packets] = value;
                return std::tie(tries, again_at, packets);
            }
        };

        frame_out send_{};
        hardware_address card_{};
        settings settings_{};
        reception reception_{};
        uint64_t now_{};
        uint16_t identification_{};
        uint8_t time_to_live_{64};
        uint8_t type_of_service_{};
        uint32_t last_number_{};
        std::map<uint32_t, hardware_address> neighbours_{};
        std::map<uint32_t, waiting_packets> waiting_{};
        lease lease_{};
        std::map<uint32_t, name_question> questions_{};
        std::map<uint16_t, port> ports_{};
        std::map<uint32_t, connection> connections_{};

        void send_frame(const hardware_address& to, uint16_t type, std::span<const uint8_t> body);
        void send_packet(uint32_t from, uint32_t to, uint8_t protocol, std::span<const uint8_t> body);
        void ask_for_card(uint32_t address);

        void take_address_message(std::span<const uint8_t> body);
        void take_packet(std::span<const uint8_t> body);
        void take_datagram(uint32_t from, uint32_t to, std::span<const uint8_t> body);
        void take_message(uint32_t from, std::span<const uint8_t> body);
        void take_segment(uint32_t from, std::span<const uint8_t> body);
        void take_lease_message(std::span<const uint8_t> message);
        void take_name_answer(std::span<const uint8_t> message);

        void send_lease_message();
        void send_name_question(name_question& asked);
        void send_segment(const connection& peer, uint32_t sequence, uint8_t flags, std::span<const uint8_t> data);
        void send_waiting(connection& peer);
        void confirm(connection& peer, uint32_t confirmed);
        void end_connection(connection& peer, connection_state state);
    };
}
