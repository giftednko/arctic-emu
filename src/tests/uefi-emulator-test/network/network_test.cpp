#include "../firmware_run.hpp"

#include <network/uefi_lan.hpp>
#include <network/uefi_network_files.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <fstream>
#include <random>

namespace sogen::test
{
    namespace
    {
        using bytes = std::vector<uint8_t>;
        using uefi::virtual_lan;

        constexpr uint64_t second = 1'000'000'000;
        constexpr uefi::hardware_address our_card{0x02, 0x00, 0x0A, 0x00, 0x02, 0x0F};
        constexpr uint8_t icmp = 1;
        constexpr uint8_t tcp = 6;
        constexpr uint8_t udp = 17;
        constexpr uint8_t fin = 0x01;
        constexpr uint8_t syn = 0x02;
        constexpr uint8_t rst = 0x04;
        constexpr uint8_t ack = 0x10;

        void put16(bytes& data, const size_t at, const uint32_t value)
        {
            data[at] = static_cast<uint8_t>(value >> 8);
            data[at + 1] = static_cast<uint8_t>(value);
        }

        void put32(bytes& data, const size_t at, const uint32_t value)
        {
            put16(data, at, value >> 16);
            put16(data, at + 2, value & 0xFFFF);
        }

        uint32_t get16(const bytes& data, const size_t at)
        {
            return uint32_t{data.at(at)} * 0x100 + data.at(at + 1);
        }

        uint32_t get32(const bytes& data, const size_t at)
        {
            return get16(data, at) * 0x10000 + get16(data, at + 2);
        }

        // The Internet checksum as RFC 1071 has it, word by word with the carry taken in each time.
        uint32_t checksum(const bytes& data, const size_t first, const size_t length, uint32_t sum = 0)
        {
            for (size_t i = 0; i < length; i += 2)
            {
                sum += uint32_t{data.at(first + i)} * 0x100 + (i + 1 < length ? data.at(first + i + 1) : 0U);
                sum = sum > 0xFFFF ? sum - 0xFFFF : sum;
            }

            return sum;
        }

        uint32_t checksum_of_ends(const uint32_t from, const uint32_t to, const uint8_t protocol, const size_t length)
        {
            bytes ends(12);
            put32(ends, 0, from);
            put32(ends, 4, to);
            ends[9] = protocol;
            put16(ends, 10, static_cast<uint32_t>(length));

            return checksum(ends, 0, ends.size());
        }

        bytes packet(const uint32_t to, const uint8_t protocol, const bytes& body)
        {
            bytes frame(34);
            std::ranges::copy(virtual_lan::router_card, frame.begin());
            std::ranges::copy(our_card, frame.begin() + 6);
            put16(frame, 12, 0x0800);
            frame[14] = 0x45;
            put16(frame, 16, static_cast<uint32_t>(20 + body.size()));
            frame[22] = 64;
            frame[23] = protocol;
            put32(frame, 26, virtual_lan::machine);
            put32(frame, 30, to);
            put16(frame, 24, 0xFFFF - checksum(frame, 14, 20));
            frame.insert(frame.end(), body.begin(), body.end());

            return frame;
        }

        bytes datagram(const uint32_t to, const uint32_t port, const bytes& data)
        {
            bytes body(8);
            put16(body, 0, 5000);
            put16(body, 2, port);
            put16(body, 4, static_cast<uint32_t>(8 + data.size()));

            body.insert(body.end(), data.begin(), data.end());

            return packet(to, udp, body);
        }

        bytes question_for(const std::string_view name)
        {
            bytes question(12);
            put16(question, 0, 0x1234);
            question[2] = 0x01;
            put16(question, 4, 1);

            for (size_t at = 0; at < name.size();)
            {
                const auto end = std::min(name.find('.', at), name.size());
                question.push_back(static_cast<uint8_t>(end - at));

                question.insert(
                    question.end(),
                    name.begin() + static_cast<std::ptrdiff_t>(at),
                    name.begin() + static_cast<std::ptrdiff_t>(end)
                );

                at = end + 1;
            }

            question.insert(question.end(), {0, 0, 1, 0, 1});

            return question;
        }

        // A message of the file server, or of a client of it.
        struct file_message
        {
            uint32_t kind{};
            uint32_t number{};
            uint32_t port{};
            bytes data{};
        };

        bytes request_for(
            const std::string_view name,
            const std::vector<std::string_view>& options = {},
            const uint8_t kind = 1
        )
        {
            bytes request{0, kind};

            const auto put = [&request](const std::string_view text) {
                request.insert(request.end(), text.begin(), text.end());
                request.push_back(0);
            };

            put(name);
            put("octet");
            std::ranges::for_each(options, put);

            return request;
        }

        std::vector<file_message> file_messages(const std::vector<bytes>& frames)
        {
            std::vector<file_message> result{};

            for (const auto& frame : frames)
            {
                EXPECT_EQ(frame.at(23), udp);
                EXPECT_EQ(get16(frame, 36), 5000U);

                const auto length = get16(frame, 38) - 8;
                const auto begin = frame.begin() + 42;

                result.push_back({
                    .kind = get16(frame, 42),
                    .number = get16(frame, 44),
                    .port = get16(frame, 34),
                    .data = {begin + 4, begin + static_cast<std::ptrdiff_t>(length)},
                });
            }

            return result;
        }

        // An answer of the network, taken apart. Its sums are looked at on the way.
        struct segment
        {
            uint32_t sequence{};
            uint32_t confirmed{};
            uint8_t flags{};
            std::string data{};
        };

        struct network
        {
            uint64_t now{second};
            std::vector<std::string> log{};

            virtual_lan lan{
                virtual_lan::host{
                    .log = [this](const std::string& text) { this->log.push_back(text); },
                    .time_of_day = [](const uint64_t time) { return 1'797'507'200 * second + time; },
                    .page = [](const std::string_view server, const std::string_view path) -> std::optional<bytes> {
                        if (path == "/long")
                        {
                            bytes page(20'000);

                            for (size_t i = 0; i < page.size(); ++i)
                            {
                                page[i] = static_cast<uint8_t>('a' + i % 23);
                            }

                            return page;
                        }

                        return uefi::known_page(server, path);
                    },
                    .file = [](const std::string_view path) -> std::optional<bytes> {
                        return path == "file" ? std::optional{pattern(5'000)}
                            : path == "whole" ? std::optional{pattern(1'024)}
                                              : std::nullopt;
                    },
                    .boot_file = "boot/start.efi",
                },
            };

            std::vector<bytes> answers()
            {
                std::vector<bytes> result{};

                while (const auto at = this->lan.next_frame())
                {
                    EXPECT_GE(*at, this->now);

                    result.push_back(this->lan.pop_frame());
                    EXPECT_GE(result.back().size(), 60U);
                }

                return result;
            }

            std::vector<bytes> ask(const bytes& frame)
            {
                this->lan.take(frame, this->now);
                return this->answers();
            }

            std::vector<segment> ask(
                const uint32_t to,
                const uint32_t port,
                const segment& asked,
                const uint32_t window = 0xFFFF
            )
            {
                bytes body(20);
                put16(body, 0, 6000);
                put16(body, 2, port);
                put32(body, 4, asked.sequence);
                put32(body, 8, asked.confirmed);
                body[12] = 0x50;
                body[13] = asked.flags;
                put16(body, 14, window);
                body.insert(body.end(), asked.data.begin(), asked.data.end());

                put16(
                    body,
                    16,
                    0xFFFF
                        - checksum(body, 0, body.size(), checksum_of_ends(virtual_lan::machine, to, tcp, body.size()))
                );

                return this->segments(this->ask(packet(to, tcp, body)), to, port);
            }

            static std::vector<segment> segments(
                const std::vector<bytes>& frames,
                const uint32_t from,
                const uint32_t port
            )
            {
                std::vector<segment> result{};

                for (const auto& frame : frames)
                {
                    EXPECT_TRUE(std::equal(our_card.begin(), our_card.end(), frame.begin()));
                    EXPECT_EQ(get16(frame, 12), 0x0800U);
                    EXPECT_EQ(checksum(frame, 14, 20), 0xFFFFU);
                    EXPECT_EQ(frame.at(23), tcp);
                    EXPECT_EQ(get32(frame, 26), from);
                    EXPECT_EQ(get32(frame, 30), virtual_lan::machine);

                    const size_t length = get16(frame, 16) - 20;

                    EXPECT_EQ(
                        checksum(frame, 34, length, checksum_of_ends(from, virtual_lan::machine, tcp, length)), 0xFFFFU
                    );

                    EXPECT_EQ(get16(frame, 34), port);
                    EXPECT_EQ(get16(frame, 36), 6000U);

                    const size_t header = size_t{frame.at(46)} / 16 * 4;

                    result.push_back({
                        .sequence = get32(frame, 38),
                        .confirmed = get32(frame, 42),
                        .flags = frame.at(47),
                        .data = std::string(
                            frame.begin() + static_cast<std::ptrdiff_t>(34 + header),
                            frame.begin() + static_cast<std::ptrdiff_t>(34 + length)
                        ),
                    });
                }

                return result;
            }

            uint32_t address_of(const std::string_view name)
            {
                const auto replies = this->ask(datagram(virtual_lan::name_server, 53, question_for(name)));
                EXPECT_EQ(replies.size(), 1U);

                const auto& reply = replies.at(0);
                EXPECT_EQ(get16(reply, 42), 0x1234U);

                const auto there = get16(reply, 48) == 1;
                EXPECT_EQ(reply.at(45) & 0xF, there ? 0 : 3);

                return there ? get32(reply, 13 + get16(reply, 16) - 3) : 0;
            }
        };

        // The machine's side of a connection to a server of pages.
        struct client
        {
            network& net;
            uint32_t server{};
            uint32_t sequence{1000};
            uint32_t wanted{};

            client(network& of, const uint32_t address)
                : net(of),
                  server(address)
            {
                const auto answer = this->net.ask(this->server, 80, {.sequence = this->sequence++, .flags = syn});
                EXPECT_EQ(answer.size(), 1U);
                EXPECT_EQ(answer.at(0).flags, syn | ack);
                EXPECT_EQ(answer.at(0).confirmed, this->sequence);

                this->wanted = answer.at(0).sequence + 1;
                EXPECT_TRUE(this->say({}).empty());
            }

            std::vector<segment> say(const std::string& data, const uint8_t flags = 0, const uint32_t window = 0xFFFF)
            {
                const segment asked{
                    .sequence = this->sequence,
                    .confirmed = this->wanted,
                    .flags = static_cast<uint8_t>(ack | flags),
                    .data = data,
                };

                this->sequence += static_cast<uint32_t>(data.size()) + ((flags & fin) != 0 ? 1 : 0);

                return this->net.ask(this->server, 80, asked, window);
            }

            std::string hear(const std::vector<segment>& segments)
            {
                std::string text{};

                for (const auto& part : segments)
                {
                    EXPECT_EQ(part.sequence, this->wanted);

                    this->wanted += static_cast<uint32_t>(part.data.size()) + ((part.flags & fin) != 0 ? 1 : 0);
                    text += part.data;
                }

                return text;
            }
        };
    }

    TEST(NetworkTest, TheCardAnswersAsItsDataSheetSays)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-network.efi");
        settings.network = true;

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings, processor), 27);
        }
    }

    TEST(NetworkTest, TheFirmwareDrivesTheCard)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-snp.efi");
        settings.network = true;

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings, processor), 50);
        }
    }

    TEST(NetworkTest, AProgramTalksToTheNetwork)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory shared{"network-pages"};
        write_network_files(shared.path());

        auto settings = settings_for("efi-test-sockets.efi");
        expect_all_passed(run_firmware(settings), 1);
        settings.network_files = shared.path();

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings, processor), 68);
        }
    }

    TEST(NetworkTest, ProgramsShareTheFramesOfTheCard)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        auto settings = settings_for("efi-test-managed.efi");
        expect_all_passed(run_firmware(settings), 1);
        settings.network = true;

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings, processor), 18);
        }
    }

    TEST(NetworkTest, AMachineStartsFromTheNetwork)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const temporary_directory shared{"network-files"};
        write_network_files(shared.path());

        auto settings = settings_for("efi-test-pxe.efi");
        settings.network_files = shared.path();

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings, processor), 51);
        }

        settings.network_files.clear();
        settings.image = shared.path() / "efi-test-pxe.efi";
        settings.system_partition = shared.path();
        settings.network_boot = true;

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings, processor), 55);
        }

        settings.load_options = u"reset";

        const auto runs = run_firmware_with_restarts(settings, 1);
        ASSERT_EQ(runs.size(), 2U) << describe(runs.back());

        expect_all_passed(runs[1], 55);

        settings.network_files = shared.path() / "deep";
        EXPECT_THROW(run_firmware(settings), std::runtime_error);
    }

    TEST(NetworkTest, AMachineStartsFromAPage)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        constexpr std::string_view image{"efi-test-http-boot.efi"};
        const temporary_directory shared{"network-start"};

        create_directories(shared.path() / "boot");
        copy_file(get_partition() / image, shared.path() / "boot" / image);

        auto settings = settings_for(image);
        expect_all_passed(run_firmware(settings), 1);
        settings.network = true;
        expect_all_passed(run_firmware(settings), 3);

        settings.http_boot = true;
        settings.network_files = shared.path();
        settings.image = shared.path() / "boot" / image;
        settings.system_partition = shared.path();

        for (const auto processor : {x86_processor::intel, x86_processor::amd})
        {
            expect_all_passed(run_firmware(settings, processor), 7);
        }

        settings.load_options = u"reset";

        const auto runs = run_firmware_with_restarts(settings, 1);
        ASSERT_EQ(runs.size(), 2U) << describe(runs.back());

        expect_all_passed(runs[1], 7);
    }

    TEST(NetworkTest, TheServersHandOutTheFilesOfTheirDirectory)
    {
        const temporary_directory shared{"network-pages"};

        const auto text = [](const std::string_view name) {
            return bytes{name.begin(), name.end()};
        };

        const auto directory = shared.path() / "shared";

        write_file(shared.path() / "secret", text("secret"));
        write_file(directory / "index.html", text("own"));
        write_file(directory / "a" / "b.txt", text("ab"));
        write_file(directory / "one.example" / "index.html", text("one"));
        write_file(directory / "one.example" / "a" / "b.txt", text("one ab"));

        EXPECT_EQ(uefi::read_shared_file(directory, "a/b.txt"), text("ab"));
        EXPECT_EQ(uefi::read_shared_file(directory, "\\a\\b.txt"), text("ab"));
        EXPECT_EQ(uefi::read_shared_file(directory, "//a/./b.txt"), text("ab"));

        const auto elsewhere = (shared.path() / "secret").string();

        for (const std::string_view path : {
                 "",
                 "/",
                 "a",
                 "none",
                 "../secret",
                 "a/../../secret",
                 "a\\..\\..\\secret",
                 "index.html:$DATA",
                 "C:secret",
                 elsewhere.c_str(),
             })
        {
            EXPECT_EQ(uefi::read_shared_file(directory, path), std::nullopt) << path;
        }

        EXPECT_EQ(uefi::page_of(directory, "one.example", "/"), text("one"));
        EXPECT_EQ(uefi::page_of(directory, "one.example:80", "/a/b.txt?c=d"), text("one ab"));
        EXPECT_EQ(uefi::page_of(directory, "two.example", "/a/b.txt"), text("ab"));
        EXPECT_EQ(uefi::page_of(directory, "", "/"), text("own"));
        EXPECT_EQ(uefi::page_of(directory, "..", "/secret"), std::nullopt);
        EXPECT_EQ(uefi::page_of({}, "one.example", "/"), std::nullopt);
    }

    TEST(NetworkTest, AFileComesBlockByBlock)
    {
        constexpr uint32_t port = 69;
        constexpr uint32_t data_block = 3;
        constexpr uint32_t failure = 5;
        constexpr uint32_t options_taken = 6;

        const auto ask = [](network& net, const uint32_t to_port, const bytes& message) {
            return file_messages(net.ask(datagram(virtual_lan::router, to_port, message)));
        };

        const auto confirm = [&](network& net, const uint32_t to_port, const uint32_t block) {
            bytes message{0, 4, 0, 0};
            put16(message, 2, block);

            return ask(net, to_port, message);
        };

        for (const auto& [name, size, last] : {std::tuple{"file", 5'000U, 10U}, std::tuple{"whole", 1'024U, 3U}})
        {
            network net{};
            bytes file{};
            auto answers = ask(net, port, request_for(name));

            for (uint32_t block = 1; block <= last; ++block)
            {
                ASSERT_EQ(answers.size(), 1U) << block;
                EXPECT_EQ(answers.front().kind, data_block);
                EXPECT_EQ(answers.front().number, block);

                EXPECT_TRUE(confirm(net, answers.front().port, block - 1).empty())
                    << "a block that was confirmed before sends nothing";

                file.insert(file.end(), answers.front().data.begin(), answers.front().data.end());
                answers = confirm(net, answers.front().port, block);
            }

            EXPECT_TRUE(answers.empty());
            EXPECT_EQ(file, pattern(size));
            EXPECT_FALSE(net.lan.next_event().has_value());
        }

        network net{};

        const auto taken = ask(
            net, port, request_for("file", {"TSIZE", "0", "blksize", "1000", "windowsize", "3", "other", "1"})
        );

        ASSERT_EQ(taken.size(), 1U);
        EXPECT_EQ(taken.front().kind, options_taken);

        std::string options{"tsize 5000 blksize 1000 windowsize 3 "};
        std::ranges::replace(options, ' ', char{});

        const auto& told = taken.front();
        std::string text{static_cast<char>(told.number >> 8), static_cast<char>(told.number)};

        text.append(told.data.begin(), told.data.end());
        EXPECT_EQ(text, options);

        const auto window = confirm(net, told.port, 0);
        ASSERT_EQ(window.size(), 3U);
        EXPECT_EQ(window.back().number, 3U);
        EXPECT_EQ(window.back().data.size(), 1'000U);

        // The second block and the third are lost, and later everything is.
        const auto again = confirm(net, told.port, 1);
        ASSERT_EQ(again.size(), 3U);
        EXPECT_EQ(again.front().number, 2U);

        net.now += 2 * second;
        net.lan.service(net.now);

        const auto repeated = file_messages(net.answers());
        ASSERT_EQ(repeated.size(), 3U);
        EXPECT_EQ(repeated.front().number, 2U);

        const auto rest = confirm(net, told.port, 4);
        ASSERT_EQ(rest.size(), 2U);
        EXPECT_EQ(rest.back().number, 6U);
        EXPECT_TRUE(rest.back().data.empty()) << "the end of a file of whole blocks";
        EXPECT_TRUE(confirm(net, told.port, 6).empty());
        EXPECT_FALSE(net.lan.next_event().has_value());

        for (const auto& request :
             {request_for("none"), request_for("file", {}, 2), bytes{0, 1, 'f'}, bytes{0, 9}, bytes{}})
        {
            const auto refused = ask(net, port, request);
            ASSERT_EQ(refused.size(), 1U);
            EXPECT_EQ(refused.front().kind, failure);
        }
    }

    TEST(NetworkTest, AMachineHasNoCardUnlessItIsAskedFor)
    {
        if (!has_samples())
        {
            GTEST_SKIP() << "The EFI samples are not built";
        }

        const auto run = run_image("efi-test-network.efi");
        expect_all_passed(run, 1);

        EXPECT_NE(run.console.find("this machine has no network card"), std::string::npos) << describe(run);

        expect_all_passed(run_image("efi-test-snp.efi"), 1);
        expect_all_passed(run_image("efi-test-pxe.efi"), 1);
    }

    TEST(NetworkTest, ANameKeepsItsAddress)
    {
        network net{};
        const auto one = net.address_of("example.com");
        const auto other = net.address_of("www.example.com");

        EXPECT_EQ(one >> 17, 0xC6120000U >> 17);
        EXPECT_EQ(other >> 17, 0xC6120000U >> 17);
        EXPECT_NE(one, other);
        EXPECT_EQ(net.address_of("EXAMPLE.com"), one);
        EXPECT_EQ(net.address_of("dns.msftncsi.com"), 0x836BFFFFU);

        for (const auto* name : {"host", "wpad.example.com", "printer.local", "2.2.0.10.in-addr.arpa"})
        {
            EXPECT_EQ(net.address_of(name), 0U) << name;
        }
    }

    TEST(NetworkTest, AWindowsFindsThePagesItKnowsTheInternetBy)
    {
        network net{};
        client one{net, net.address_of("www.msftconnecttest.com")};

        const auto page = one.hear(
            one.say("GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\nConnection: Close\r\n\r\n")
        );

        EXPECT_TRUE(page.starts_with("HTTP/1.1 200 OK\r\n")) << page;
        EXPECT_TRUE(page.ends_with("\r\n\r\nMicrosoft Connect Test")) << page;

        // The server has ended it, and is asked for nothing any more once the machine has as well.
        EXPECT_EQ(one.say({}, fin).size(), 1U);
        EXPECT_FALSE(net.lan.next_event().has_value());

        const auto gone = one.say("GET");
        ASSERT_EQ(gone.size(), 1U);
        EXPECT_EQ(gone[0].flags, rst);

        client other{net, net.address_of("www.msftncsi.com")};

        EXPECT_TRUE(other.hear(other.say("GET /ncsi.txt HTTP/1.1\r\nHost: www.msftncsi.com\r\n\r\n"))
                        .ends_with("\r\n\r\nMicrosoft NCSI"));

        EXPECT_TRUE(
            other.hear(other.say("GET /other HTTP/1.1\r\nHost: www.msftncsi.com\r\n\r\n")).starts_with("HTTP/1.1 404 ")
        );

        const auto head = other.hear(other.say("HEAD /ncsi.txt HTTP/1.1\r\nHost: www.msftncsi.com\r\n\r\n"));
        EXPECT_NE(head.find("Content-Length: 14\r\n"), std::string::npos) << head;
        EXPECT_TRUE(head.ends_with("\r\n\r\n")) << head;
    }

    TEST(NetworkTest, ARequestComesInAnyPiecesAndTwice)
    {
        network net{};
        client one{net, net.address_of("www.msftncsi.com")};
        const std::string request = "GET /ncsi.txt HTTP/1.1\r\nHost: www.msftncsi.com\r\n\r\n";
        std::string page{};

        for (size_t i = 0; i < request.size(); ++i)
        {
            const auto before = one.sequence;

            page += one.hear(one.say(request.substr(i, 1)));

            // Once more what came already: it is confirmed again, and nothing else comes of it.
            one.sequence = before;

            const auto again = one.say(request.substr(i, 1));
            ASSERT_EQ(again.size(), 1U);
            EXPECT_EQ(again[0].confirmed, one.sequence);
            EXPECT_TRUE(again[0].data.empty());
        }

        EXPECT_TRUE(page.ends_with("\r\n\r\nMicrosoft NCSI")) << page;

        // What comes before its turn is not taken: the server says what it waits for.
        const auto wanted = one.sequence;

        one.sequence += 10;

        const auto early = one.say("GET ");
        ASSERT_EQ(early.size(), 1U);
        EXPECT_EQ(early[0].confirmed, wanted);
    }

    TEST(NetworkTest, WhatNobodyConfirmsIsSentAgain)
    {
        network net{};
        client one{net, net.address_of("example.com")};

        // No more than the machine has room for, and the rest as it makes room.
        const auto first = one.say("GET /long HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", 0, 1000);
        size_t size{};

        for (const auto& part : first)
        {
            size += part.data.size();
        }

        EXPECT_EQ(size, 1000U);
        EXPECT_FALSE(net.lan.next_event().value_or(0) > net.now + second);

        // Nobody says a word: the same comes again, later each time.
        uint64_t last_pause{};

        for (size_t i = 0; i < 3; ++i)
        {
            const auto next = net.lan.next_event();
            ASSERT_TRUE(next.has_value());
            EXPECT_GT(*next - net.now, last_pause);

            last_pause = *next - net.now;
            net.lan.service(*next - 1);

            EXPECT_FALSE(net.lan.next_frame().has_value());

            net.now = *next;
            net.lan.service(net.now);

            const auto again = network::segments(net.answers(), one.server, 80);
            ASSERT_EQ(again.size(), first.size());

            for (size_t k = 0; k < again.size(); ++k)
            {
                EXPECT_EQ(again[k].sequence, first[k].sequence);
                EXPECT_EQ(again[k].data, first[k].data);
            }
        }

        auto text = one.hear(first);

        for (size_t i = 0; i < 100 && (text.size() < 20'000); ++i)
        {
            text += one.hear(one.say({}));
        }

        const auto begin = text.find("\r\n\r\n") + 4;
        ASSERT_EQ(text.size() - begin, 20'000U);

        for (size_t i = 0; i < 20'000; ++i)
        {
            ASSERT_EQ(text[begin + i], static_cast<char>('a' + i % 23)) << i;
        }

        // A machine that is gone is given up in the end.
        client silent{net, net.address_of("example.org")};
        (void)silent.say("GET /long HTTP/1.1\r\nHost: example.org\r\n\r\n");

        size_t tries{};

        while (const auto next = net.lan.next_event())
        {
            ASSERT_LT(++tries, 100U);

            net.now = *next;
            net.lan.service(net.now);
            (void)net.answers();
        }

        EXPECT_GE(tries, 3U);
    }

    TEST(NetworkTest, WhatNobodyTakesIsRefused)
    {
        network net{};
        const auto refused = net.ask(net.address_of("example.com"), 443, {.sequence = 77, .flags = syn});

        ASSERT_EQ(refused.size(), 1U);
        EXPECT_EQ(refused[0].flags, rst | ack);
        EXPECT_EQ(refused[0].confirmed, 78U);

        // RFC 792: the answer quotes the packet's header and the first eight bytes behind it.
        const auto question = datagram(virtual_lan::router, 9999, {1, 2, 3, 4});
        const auto answer = net.ask(question);

        ASSERT_EQ(answer.size(), 1U);
        EXPECT_EQ(answer[0].at(23), icmp);
        EXPECT_EQ(get16(answer[0], 34), 0x0303U);
        EXPECT_EQ(checksum(answer[0], 34, 36), 0xFFFFU);
        EXPECT_TRUE(std::equal(question.begin() + 14, question.begin() + 42, answer[0].begin() + 42));

        // To another machine's card, or to a machine that is not there, nobody says anything.
        auto other = question;
        other[5] ^= 1;

        EXPECT_TRUE(net.ask(other).empty());
        EXPECT_TRUE(net.ask(datagram(0x0A000263, 9999, {1})).empty());
    }

    TEST(NetworkTest, NoFrameIsTooBrokenForIt)
    {
        network net{};
        const auto server = net.address_of("example.com");
        client one{net, server};

        std::vector<bytes> frames{
            datagram(virtual_lan::name_server, 53, question_for("example.com")),
            datagram(virtual_lan::router, 123, bytes(48, 0x1B)),
            datagram(0xFFFFFFFF, 67, bytes(300, 1)),
            datagram(virtual_lan::router, 9999, {1, 2, 3}),
        };

        bytes body(20);
        put16(body, 0, 6000);
        put16(body, 2, 80);
        put32(body, 4, one.sequence);
        put32(body, 8, one.wanted);
        body[12] = 0x50;
        body[13] = ack;
        frames.push_back(packet(server, tcp, body));

        bytes arp(42);
        std::ranges::fill(arp.begin(), arp.begin() + 6, uint8_t{0xFF});
        put16(arp, 12, 0x0806);

        put32(arp, 14, 0x00010800);
        put32(arp, 18, 0x06040001);
        put32(arp, 38, virtual_lan::router);

        frames.push_back(arp);
        EXPECT_EQ(net.ask(arp).size(), 1U);

        // NOLINTNEXTLINE(bugprone-random-generator-seed,cert-msc32-c,cert-msc51-cpp)
        std::mt19937 random{42};

        for (size_t round = 0; round < 20'000; ++round)
        {
            auto frame = frames[random() % frames.size()];
            const auto header_is_right = random() % 4 != 0;

            for (size_t i = random() % 4; i != 0; --i)
            {
                frame[random() % frame.size()] = static_cast<uint8_t>(random());
            }

            if (random() % 4 == 0)
            {
                frame.resize(random() % (frame.size() + 1));
            }

            if (header_is_right && frame.size() >= 34 && get16(frame, 12) == 0x0800)
            {
                put16(frame, 24, 0);
                put16(frame, 24, 0xFFFF - checksum(frame, 14, 20));

                if (frame[23] == tcp && frame.size() >= 54)
                {
                    const auto length = frame.size() - 34;

                    put16(frame, 50, 0);

                    put16(
                        frame,
                        50,
                        0xFFFF
                            - checksum(
                                frame, 34, length, checksum_of_ends(get32(frame, 26), get32(frame, 30), tcp, length)
                            )
                    );
                }
            }

            (void)net.ask(frame);
            net.now += 1'000'000;
            net.lan.service(net.now);
        }

        (void)net.answers();
        EXPECT_EQ(net.address_of("example.com"), server);
    }

    TEST(NetworkTest, ItIsPutAwayAndGoneOnWith)
    {
        network net{};
        client one{net, net.address_of("example.com")};
        auto text = one.hear(one.say("GET /long HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", 0, 3000));

        utils::buffer_serializer kept{};
        net.lan.serialize(kept);

        network later{};
        utils::buffer_deserializer from{kept.get_buffer()};

        later.lan.deserialize(from);
        later.now = net.now;

        auto same = one;
        auto text_later = text;

        for (size_t i = 0; i < 20; ++i)
        {
            const auto here = one.say({});

            const auto there = later.ask(
                same.server, 80, {.sequence = same.sequence, .confirmed = same.wanted, .flags = ack}
            );

            ASSERT_EQ(here.size(), there.size());

            text += one.hear(here);
            text_later += same.hear(there);
        }

        EXPECT_EQ(text, text_later);
        EXPECT_GT(text.size(), 20'000U);
        EXPECT_EQ(later.address_of("example.com"), one.server);
    }
}
