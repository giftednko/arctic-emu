#include <network/uefi_ip_stack.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <random>

namespace sogen::test
{
    namespace
    {
        using uefi::ip_stack;
        using uefi::virtual_lan;
        using bytes = std::vector<uint8_t>;

        constexpr uint64_t second = 1'000'000'000;
        constexpr uefi::hardware_address card{0x02, 0x00, 0x0A, 0x00, 0x02, 0x0F};

        bytes page_of(const size_t size)
        {
            bytes page(size);

            for (size_t i = 0; i < size; ++i)
            {
                page[i] = static_cast<uint8_t>(i * 7 + i / 251);
            }

            return page;
        }

        bytes bytes_of(const std::string_view text)
        {
            return {text.begin(), text.end()};
        }

        // The machine's side and the played network's, with a cable that loses the frames it is told to.
        struct cable
        {
            uint64_t now{second};
            std::mt19937 chance{};
            size_t loses_one_of{};
            bytes page{};

            virtual_lan lan{
                {
                    .time_of_day = [](const uint64_t time) { return time; },
                    .page = [this](std::string_view, const std::string_view path) -> std::optional<bytes> {
                        return path == "/file" ? std::optional{this->page} : std::nullopt;
                    },
                },
            };

            ip_stack stack{
                [this](const bytes& frame) {
                    if (!this->is_lost())
                    {
                        this->lan.take(frame, this->now);
                    }
                },
            };

            bool is_lost()
            {
                return this->loses_one_of != 0 && this->chance() % this->loses_one_of == 0;
            }

            template <typename Condition>
            bool run_until(Condition&& holds, const uint64_t most = 120 * second)
            {
                const auto end = this->now + most;

                while (!holds())
                {
                    constexpr auto never = UINT64_MAX;

                    const auto next = std::min({
                        this->lan.next_frame().value_or(never),
                        this->lan.next_event().value_or(never),
                        this->stack.next_event().value_or(never),
                    });

                    if (next > end)
                    {
                        return false;
                    }

                    this->now = std::max(this->now, next);

                    while (this->lan.next_frame().value_or(never) <= this->now)
                    {
                        const auto frame = this->lan.pop_frame();

                        if (!this->is_lost())
                        {
                            this->stack.take(frame, this->now);
                        }
                    }

                    this->lan.service(this->now);
                    this->stack.service(this->now);
                }

                return true;
            }

            bool get_address()
            {
                this->stack.set_card(card);
                this->stack.ask_for_address({}, this->now);

                return this->run_until([this] {
                    return this->stack.address_lease().how != ip_stack::progress::under_way;
                }) && this->stack.address_lease().how == ip_stack::progress::done;
            }

            std::optional<uint32_t> address_of(const std::string& name)
            {
                const auto id = this->stack.ask_for_name(name, this->now);
                this->run_until([&] { return this->stack.question(id)->how != ip_stack::progress::under_way; });

                const auto asked = *this->stack.question(id);

                this->stack.forget_question(id);

                return asked.how == ip_stack::progress::done ? std::optional{asked.addresses.front()} : std::nullopt;
            }

            // What is taken out in small parts opens the window again and again.
            bytes receive_all(const uint32_t id)
            {
                bytes answer{};

                const auto take_part = [&] {
                    const auto part = this->stack.receive(id, 5000, this->now);
                    answer.insert(answer.end(), part.begin(), part.end());

                    return !part.empty();
                };

                this->run_until([&] {
                    return !take_part() && this->stack.find_connection(id)->state != ip_stack::connection_state::open;
                });

                while (take_part())
                {
                }

                return answer;
            }

            bytes get(const uint32_t server, const std::string_view path)
            {
                const auto id = this->stack.connect(server, 80, 0, this->now);

                this->run_until([&] {
                    return this->stack.find_connection(id)->state != ip_stack::connection_state::opening;
                });

                this->stack.send(
                    id,
                    bytes_of("GET " + std::string{path} + " HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n"),
                    this->now
                );

                const auto answer = this->receive_all(id);

                EXPECT_EQ(this->stack.find_connection(id)->state, ip_stack::connection_state::peer_finished);

                this->stack.finish(id, this->now);

                EXPECT_TRUE(this->run_until([&] {
                    return this->stack.find_connection(id)->state == ip_stack::connection_state::closed;
                }));

                this->stack.abort(id, this->now);

                return answer;
            }
        };

        bytes body_of(const bytes& answer)
        {
            constexpr std::string_view end_of_head = "\r\n\r\n";

            const auto end = std::ranges::search(answer, end_of_head, [](const uint8_t a, const char b) {
                return a == uint8_t(b);
            });

            return {end.end(), answer.end()};
        }
    }

    TEST(IpStackTest, GetsItsAddressFromTheNetwork)
    {
        cable wire{};
        ASSERT_TRUE(wire.get_address());

        const auto& own = wire.stack.configuration();
        EXPECT_EQ(own.address, virtual_lan::machine);
        EXPECT_EQ(own.mask, virtual_lan::mask);
        EXPECT_EQ(own.router, virtual_lan::router);
        EXPECT_EQ(own.name_servers, std::vector{virtual_lan::name_server});

        // The transaction is the client's, and both messages are for its card (RFC 2131, 2).
        const auto& lease = wire.stack.address_lease();

        for (const auto* message : {&lease.offer, &lease.confirmation})
        {
            ASSERT_GE(message->size(), size_t{240});
            EXPECT_TRUE(std::equal(message->begin() + 4, message->begin() + 8, lease.question.begin() + 4));
            EXPECT_TRUE(std::equal(card.begin(), card.end(), message->begin() + 28));
        }
    }

    TEST(IpStackTest, GetsNamesAndPagesWhole)
    {
        cable wire{.page = page_of(300'000)};
        ASSERT_TRUE(wire.get_address());

        const auto server = wire.address_of("a.example");
        ASSERT_TRUE(server);
        EXPECT_EQ(wire.address_of("a.example"), server);
        EXPECT_FALSE(wire.address_of("nowhere"));
        EXPECT_EQ(body_of(wire.get(*server, "/file")), wire.page);
    }

    // RFC 9293, 3.8: what is lost is sent again, and what comes twice is taken once.
    TEST(IpStackTest, GetsAllOfAPageOverACableThatLosesFrames)
    {
        for (const size_t loses_one_of : {5, 10, 20})
        {
            cable wire{.loses_one_of = loses_one_of, .page = page_of(60'000)};
            ASSERT_TRUE(wire.get_address()) << loses_one_of;

            const auto server = wire.address_of("a.example");
            ASSERT_TRUE(server) << loses_one_of;
            EXPECT_EQ(body_of(wire.get(*server, "/file")), wire.page) << loses_one_of;
        }
    }

    TEST(IpStackTest, IsToldThatNobodyListens)
    {
        cable wire{};
        ASSERT_TRUE(wire.get_address());

        const auto port = wire.stack.open_port(0);
        ASSERT_TRUE(port);
        EXPECT_FALSE(wire.stack.open_port(*port));

        wire.stack.send_datagram(
            {.from = virtual_lan::machine, .to = virtual_lan::router, .from_port = *port, .to_port = 9, .data = {1, 2}},
            wire.now
        );

        ASSERT_TRUE(wire.run_until([&] { return !wire.stack.find_port(*port)->refusal.empty(); }));

        // Destination unreachable, port unreachable (RFC 792).
        EXPECT_EQ(wire.stack.find_port(*port)->refusal[0], 3);
        EXPECT_EQ(wire.stack.find_port(*port)->refusal[1], 3);

        const auto id = wire.stack.connect(virtual_lan::router, 9, 0, wire.now);

        ASSERT_TRUE(wire.run_until([&] {
            return wire.stack.find_connection(id)->state != ip_stack::connection_state::opening;
        }));

        EXPECT_EQ(wire.stack.find_connection(id)->state, ip_stack::connection_state::refused);
    }

    TEST(IpStackTest, GivesUpOnANeighbourThatDoesNotAnswer)
    {
        constexpr uint32_t nobody = 0x0A000263;
        cable wire{};

        ASSERT_TRUE(wire.get_address());
        EXPECT_TRUE(wire.run_until([&] { return wire.stack.card_of(virtual_lan::router, wire.now).has_value(); }));
        EXPECT_EQ(wire.stack.card_of(virtual_lan::router, wire.now), virtual_lan::router_card);
        EXPECT_FALSE(wire.stack.card_of(nobody, wire.now));
        EXPECT_TRUE(wire.run_until([&] { return wire.stack.gave_up(nobody); }));
    }

    TEST(IpStackTest, GoesOnFromWhatItWasSavedAs)
    {
        cable wire{.page = page_of(90'000)};
        ASSERT_TRUE(wire.get_address());

        const auto server = wire.address_of("a.example").value_or(0);
        const auto id = wire.stack.connect(server, 80, 0, wire.now);

        wire.stack.send(id, bytes_of("GET /file HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n"), wire.now);
        ASSERT_TRUE(wire.run_until([&] { return wire.stack.find_connection(id)->received.size() > 20'000; }));

        utils::buffer_serializer saved{};
        wire.stack.serialize(saved);

        utils::buffer_deserializer read{saved.get_buffer()};
        ip_stack other{[&](const bytes& frame) { wire.lan.take(frame, wire.now); }};

        other.deserialize(read);
        std::swap(wire.stack, other);

        EXPECT_EQ(body_of(wire.receive_all(id)), wire.page);
    }
}
