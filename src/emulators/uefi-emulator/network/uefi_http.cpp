#include "../uefi_internal.hpp"
#include "uefi_network_card.hpp"
#include "uefi_packets.hpp"

#include <algorithm>
#include <charconv>
#include <ranges>

// EFI_HTTP_PROTOCOL (UEFI 2.10, 29.6) as a client.

namespace sogen
{
    namespace
    {
        namespace http = uefi::http;
        using uefi::ip_stack;
        using namespace uefi::packets;

        constexpr uint64_t millisecond = 1'000'000;

        // How long a machine waits that starts from a page, for its address and for each answer.
        constexpr uint64_t longest_start = 60'000 * millisecond;
        constexpr size_t longest_address = 2048;
        constexpr size_t most_fields = 100;
        constexpr std::string_view end_of_head{"\r\n\r\n"};

        struct web_address
        {
            std::string server{};
            uint16_t port{80};
            std::string path{"/"};
        };

        std::string lower(const std::string_view text)
        {
            std::string result{text};

            std::ranges::transform(result, result.begin(), [](const char c) {
                return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
            });

            return result;
        }

        template <typename T>
        std::optional<T> number_in(const std::string_view text)
        {
            T value{};
            const auto [behind, error] = std::from_chars(text.data(), text.data() + text.size(), value);

            return error == std::errc{} && behind == text.data() + text.size() ? std::optional{value} : std::nullopt;
        }

        std::optional<web_address> take_apart(const std::string& text)
        {
            constexpr std::string_view scheme{"http://"};

            if (!lower(text).starts_with(scheme))
            {
                return std::nullopt;
            }

            const auto rest = std::string_view{text}.substr(scheme.size(), text.find('#') - scheme.size());
            const auto host_end = std::min(rest.find_first_of("/?"), rest.size());
            const auto host = rest.substr(0, host_end);
            const auto colon = host.find(':');
            web_address address{.server = std::string{host.substr(0, colon)}};

            if (colon != std::string_view::npos)
            {
                const auto port = number_in<uint16_t>(host.substr(colon + 1));

                if (!port || *port == 0)
                {
                    return std::nullopt;
                }

                address.port = *port;
            }

            const auto path = rest.substr(host_end);
            address.path = path.starts_with('/') ? std::string{path} : "/" + std::string{path};

            return address.server.empty() ? std::nullopt : std::optional{std::move(address)};
        }

        std::optional<uint32_t> address_in(const std::string_view text)
        {
            uint32_t address{};
            size_t parts{};

            for (const auto part : text | std::views::split('.'))
            {
                const auto value = number_in<uint8_t>(std::string_view{part.begin(), part.end()});

                if (!value)
                {
                    return std::nullopt;
                }

                address = address << 8 | *value;
                ++parts;
            }

            return parts == sizeof(address) ? std::optional{address} : std::nullopt;
        }

        struct answer_head
        {
            uint32_t status{};
            bool is_error{};
            uint64_t length{};
            std::vector<std::pair<std::string, std::string>> fields{};
        };

        answer_head read_head(const std::string_view text)
        {
            answer_head head{};
            const auto first = text.substr(0, text.find("\r\n"));

            const auto code =
                number_in<uint16_t>(first.substr(std::min(first.find(' ') + 1, first.size()), 3)).value_or(0);

            const auto known = std::ranges::find(http::status_codes, code);

            head.status = known != http::status_codes.end() ? static_cast<uint32_t>(known - http::status_codes.begin())
                                                            : 0;

            head.is_error = code < 100 || code >= 400;

            for (auto at = first.size() + 2; at < text.size();)
            {
                const auto end = std::min(text.find("\r\n", at), text.size());
                const auto line = text.substr(at, end - at);

                at = end + 2;

                const auto colon = line.find(':');

                if (colon == std::string_view::npos || head.fields.size() == most_fields)
                {
                    continue;
                }

                const auto value = line.substr(std::min(line.find_first_not_of(' ', colon + 1), line.size()));
                head.fields.emplace_back(line.substr(0, colon), value);

                if (lower(line.substr(0, colon)) == "content-length")
                {
                    head.length = number_in<uint64_t>(value).value_or(0);
                }
            }

            return head;
        }
    }

    uefi::status uefi_emulator::impl::configure_http(network_child& child, const uint64_t place)
    {
        if (place == 0)
        {
            this->settle_child(child);
            return uefi::success;
        }

        const auto wanted = this->read<http::config>(place);

        if (wanted.version > http::version_1_1 || wanted.access_point == 0)
        {
            return uefi::invalid_parameter;
        }

        if (child.configured)
        {
            return uefi::already_started;
        }

        if (wanted.local_is_ipv6 != 0)
        {
            return uefi::unsupported;
        }

        const auto access = this->read<http::access_point>(wanted.access_point);
        const auto status = this->take_address(access.default_address != 0, access.address, access.mask);

        // The first request waits for an address that is on its way.
        if (status != uefi::success && !(status == uefi::no_mapping && this->addressing.asked))
        {
            return status;
        }

        child.configured = true;
        child.http = wanted;
        child.access = access;

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::ask_server(network_child& child, const uint64_t token)
    {
        const auto place = token != 0 ? this->read<uint64_t>(token + offsetof(uefi::ip4::token, packet)) : 0;
        const auto message = place != 0 ? this->read<http::message>(place) : http::message{};

        if (place == 0 || message.data == 0 || message.header_count > most_fields
            || (message.header_count != 0 && message.headers == 0) || (message.body_length != 0 && message.body == 0)
            || message.body_length > this->ram_top)
        {
            return uefi::invalid_parameter;
        }

        const auto wanted = this->read<http::request>(message.data);
        const auto text = wanted.url != 0 ? this->plain_text(wanted.url, longest_address) : std::nullopt;

        if (wanted.method >= http::methods.size() || !text)
        {
            return uefi::invalid_parameter;
        }

        auto address = take_apart(*text);

        if (!address || wanted.method == http::method_connect)
        {
            this->log.warn(
                "Http.Request only speaks plain HTTP, and %s %s is not that\n",
                http::methods[wanted.method].data(),
                text->c_str()
            );

            return uefi::unsupported;
        }

        if (has_token(child, network_token::work::send))
        {
            return uefi::not_ready;
        }

        const auto status = this->begin_token(child, {.place = token, .what = network_token::work::send}, false);

        if (status != uefi::success)
        {
            return status;
        }

        auto& web = child.web;
        const auto* peer = this->network_stack.find_connection(child.connection);

        const auto goes_on = peer != nullptr && peer->state == ip_stack::connection_state::open
            && web.server == address->server && web.port == address->port && web.left == 0;

        if (!goes_on)
        {
            this->network_stack.abort(child.connection, this->machine_time());
            child.connection = 0;
            child.sent = 0;
            web = {.at = web_exchange::step::looks_for_server, .server = address->server, .port = address->port};
        }

        web.in_body = false;
        web.asks_head_only = wanted.method == http::method_head;

        add(web.unsent,
            std::string{http::methods[wanted.method]} + " " + address->path
                + (child.http.version == http::version_1_1 ? " HTTP/1.1\r\n" : " HTTP/1.0\r\n"));

        for (uint64_t i = 0; i < message.header_count; ++i)
        {
            const auto field = this->read<http::header>(message.headers + i * sizeof(http::header));

            add(web.unsent,
                this->letters_at(field.name, longest_address) + ": " + this->letters_at(field.value, longest_address)
                    + "\r\n");
        }

        add(web.unsent, std::string_view{"\r\n"});

        const auto head_end = web.unsent.size();
        web.unsent.resize(head_end + static_cast<size_t>(message.body_length));
        this->read_memory(message.body, web.unsent.data() + head_end, static_cast<size_t>(message.body_length));
        this->service_children();

        return uefi::success;
    }

    // A request on its way: the server's address, a connection, and what is to be said.
    std::optional<uefi::status> uefi_emulator::impl::go_on_asking(network_child& child, network_token& token)
    {
        using stage = web_exchange::step;

        auto& web = child.web;
        const auto now = this->machine_time();

        if (web.at == stage::looks_for_server)
        {
            if (this->network_stack.configuration().address == 0)
            {
                return this->addressing.asked ? std::nullopt : std::optional{uefi::no_mapping};
            }

            auto address = address_in(web.server);

            if (!address && web.question == 0)
            {
                web.question = this->network_stack.ask_for_name(web.server, now);
            }

            if (const auto* asked = this->network_stack.question(web.question))
            {
                if (asked->how == ip_stack::progress::under_way)
                {
                    return std::nullopt;
                }

                address = asked->addresses.empty() ? std::nullopt : std::optional{asked->addresses.front()};
                this->network_stack.forget_question(std::exchange(web.question, 0));
            }

            if (!address)
            {
                web = {};
                return uefi::not_found;
            }

            const auto port = child.access.port != 0 ? child.access.port : this->network_stack.free_port();
            child.connection = this->network_stack.connect(*address, web.port, port, now);
            web.at = stage::connects;
        }

        if (web.at == stage::connects)
        {
            const auto status = this->look_at_sending(child, 0);

            if (!status || *status != uefi::success)
            {
                return status;
            }

            web.at = stage::talks;
        }

        if (!web.unsent.empty())
        {
            child.sent += web.unsent.size();
            token.goal = child.sent;
            this->network_stack.send(child.connection, std::exchange(web.unsent, {}), now);
        }

        return this->look_at_sending(child, token.goal);
    }

    std::optional<uefi::status> uefi_emulator::impl::read_answer(network_child& child, const network_token& token)
    {
        auto& web = child.web;
        auto* peer = this->network_stack.find_connection(child.connection);

        if (peer == nullptr)
        {
            // The request that leads there is still under way.
            return web.at == web_exchange::step::looks_for_server ? std::nullopt : std::optional{uefi::aborted};
        }

        add(web.came, this->network_stack.receive(child.connection, SIZE_MAX, this->machine_time()));

        const auto is_over = peer->state != ip_stack::connection_state::open
            && peer->state != ip_stack::connection_state::opening;

        const auto place = this->read<uint64_t>(token.place + offsetof(uefi::ip4::token, packet));
        auto message = this->read<http::message>(place);
        auto status = uefi::success;
        const auto wants_head = message.data != 0;

        if (wants_head)
        {
            const std::string_view text{reinterpret_cast<const char*>(web.came.data()), web.came.size()};
            const auto end = web.in_body ? std::string_view::npos : text.find(end_of_head);

            if (end == std::string_view::npos)
            {
                return is_over ? std::optional{uefi::connection_fin} : std::nullopt;
            }

            const auto head = read_head(text.substr(0, end));

            web.came.erase(web.came.begin(), web.came.begin() + static_cast<std::ptrdiff_t>(end + end_of_head.size()));
            web.in_body = true;
            web.left = web.asks_head_only ? 0 : head.length;

            status = head.is_error ? uefi::http_error : uefi::success;
            this->write(message.data, head.status);
            message.header_count = head.fields.size();
            message.headers = this->hand_out_fields(head.fields);
        }

        const auto room = message.body != 0 ? message.body_length : 0;
        const auto size = static_cast<size_t>(std::min<uint64_t>({room, web.left, web.came.size()}));

        if (!wants_head && room != 0 && size == 0 && web.left != 0)
        {
            return is_over ? std::optional{uefi::connection_fin} : std::nullopt;
        }

        this->write_memory(message.body, web.came.data(), size);
        web.came.erase(web.came.begin(), web.came.begin() + static_cast<std::ptrdiff_t>(size));
        web.left -= size;
        message.body_length = size;
        this->write(place, message);

        return status;
    }

    // The table of an answer's fields and each of its texts, which are the program's to free.
    uint64_t uefi_emulator::impl::hand_out_fields(const std::vector<std::pair<std::string, std::string>>& fields)
    {
        const auto hand_out = [this](const std::string& text) {
            return this->hand_out_bytes({reinterpret_cast<const uint8_t*>(text.c_str()), text.size() + 1});
        };

        std::vector<http::header> table{};

        for (const auto& [name, value] : fields)
        {
            table.push_back({.name = hand_out(name), .value = hand_out(value)});
        }

        return table.empty() ? 0
                             : this->hand_out_bytes(
                                   {reinterpret_cast<const uint8_t*>(table.data()), table.size() * sizeof(http::header)}
                               );
    }

    std::optional<uefi::status> uefi_emulator::impl::look_at_http(network_child& child, network_token& token)
    {
        return token.what == network_token::work::send ? this->go_on_asking(child, token)
                                                       : this->read_answer(child, token);
    }

    // --[ Starting from a page
    // ]----------------------------------------------------------------------------------------

    // A page of a server as the firmware itself fetches it, or only how long it is.
    guest_task<uefi_emulator::impl::web_answer> uefi_emulator::impl::fetch_page(
        const std::string address,
        const bool head_only
    )
    {
        const auto wanted = take_apart(address);

        if (!wanted)
        {
            co_return web_answer{.status = uefi::unsupported};
        }

        const auto end = this->machine_time() + longest_start;
        auto server = address_in(wanted->server);

        if (!server)
        {
            const auto id = this->network_stack.ask_for_name(wanted->server, this->machine_time());
            const auto& asked = *this->network_stack.question(id);

            co_await this->wait_on_network([&asked] { return asked.how != ip_stack::progress::under_way; }, end);
            server = asked.addresses.empty() ? std::nullopt : std::optional{asked.addresses.front()};
            this->network_stack.forget_question(id);
        }

        if (!server)
        {
            co_return web_answer{.status = uefi::not_found};
        }

        const auto id = this->network_stack.connect(
            *server, wanted->port, this->network_stack.free_port(), this->machine_time()
        );

        const auto& peer = *this->network_stack.find_connection(id);

        const auto text = (head_only ? "HEAD " : "GET ") + wanted->path + " HTTP/1.1\r\nHost: " + wanted->server
            + "\r\nAccept: */*\r\nUser-Agent: UefiHttpBoot/1.0\r\nConnection: close\r\n\r\n";

        this->network_stack.send(
            id, {reinterpret_cast<const uint8_t*>(text.data()), text.size()}, this->machine_time()
        );

        std::vector<uint8_t> came{};

        const auto take = [&] {
            add(came, this->network_stack.receive(id, SIZE_MAX, this->machine_time()));
            return peer.state != ip_stack::connection_state::opening && peer.state != ip_stack::connection_state::open;
        };

        size_t head_end = std::string_view::npos;

        co_await this->wait_on_network(
            [&] {
                const auto is_over = take();

                head_end = std::string_view{reinterpret_cast<const char*>(came.data()), came.size()}.find(end_of_head);

                return is_over || head_end != std::string_view::npos;
            },
            end
        );

        web_answer answer{.status = uefi::no_response};

        if (head_end != std::string_view::npos)
        {
            const auto head = read_head({reinterpret_cast<const char*>(came.data()), head_end});

            came.erase(came.begin(), came.begin() + static_cast<std::ptrdiff_t>(head_end + end_of_head.size()));
            answer.status = head.is_error ? uefi::http_error : uefi::success;
            answer.length = head.length;
        }

        if (answer.status == uefi::success && !head_only)
        {
            co_await this->wait_on_network([&] { return take() || came.size() >= answer.length; }, end);
            answer.status = came.size() >= answer.length ? uefi::success : uefi::no_response;
            answer.page = std::move(came);
        }

        this->network_stack.abort(id, this->machine_time());

        co_return answer;
    }

    // The address of the machine, and with it that of the page it is to start from (UEFI 2.10, 24.7.3).
    guest_task<uefi::status> uefi_emulator::impl::find_page_to_load()
    {
        constexpr std::string_view client{"HTTPClient"};
        constexpr std::string_view name{"HTTPClient:Arch:00016:UNDI:003016"};
        constexpr uint8_t option_client = 60;
        constexpr uint8_t option_page = 67;

        std::vector<uint8_t> options{option_client, static_cast<uint8_t>(name.size())};
        add(options, name);
        add(options, std::array<uint8_t, 4>{93, 2, 0, 16});
        this->network_stack.ask_for_address(std::move(options), this->machine_time());

        const auto& lease = this->network_stack.address_lease();

        co_await this->wait_on_network(
            [&lease] { return lease.how != ip_stack::progress::under_way; }, this->machine_time() + longest_start
        );

        if (lease.how != ip_stack::progress::done)
        {
            co_return uefi::no_response;
        }

        this->network_stack.configure(lease.offered);

        const auto page = ip_stack::option_of(lease.confirmation, option_page);
        const auto server = ip_stack::option_of(lease.confirmation, option_client);

        if (page.empty()
            || !std::string_view{reinterpret_cast<const char*>(server.data()), server.size()}.starts_with(client))
        {
            co_return uefi::not_found;
        }

        this->web_loader.page.assign(page.begin(), page.end());

        co_return uefi::success;
    }

    guest_task<uefi::status> uefi_emulator::impl::load_by_http(const uint64_t size_place, const uint64_t buffer)
    {
        if (const auto status = this->open_address_settings(); status != uefi::success)
        {
            co_return status;
        }

        if (this->web_loader.page.empty())
        {
            if (const auto status = co_await this->find_page_to_load(); status != uefi::success)
            {
                co_return status;
            }
        }

        const auto room = buffer != 0 ? this->read<uint64_t>(size_place) : 0;
        auto answer = co_await this->fetch_page(this->web_loader.page, true);

        if (answer.status == uefi::success)
        {
            this->write(size_place, answer.length);

            if (room < answer.length)
            {
                co_return uefi::buffer_too_small;
            }

            answer = co_await this->fetch_page(this->web_loader.page, false);
            this->write(size_place, answer.length);

            if (answer.status == uefi::success && room < answer.length)
            {
                co_return uefi::buffer_too_small;
            }
        }

        if (answer.status != uefi::success)
        {
            this->web_loader.page.clear();
            co_return answer.status;
        }

        this->write_memory(buffer, answer.page.data(), static_cast<size_t>(answer.length));
        this->name_web_loader();

        co_return uefi::success;
    }

    // The path of the handle that loads, with the machine's place on the network and the page in it once they are
    // known.
    void uefi_emulator::impl::name_web_loader()
    {
        constexpr auto messaging = uefi::device_path::type_messaging;

        auto& loader = this->web_loader;
        const auto is_known = !loader.page.empty();
        const auto own = is_known ? this->network_stack.configuration() : ip_stack::settings{};
        const auto wanted = take_apart(loader.page);

        std::vector<uint8_t> place{};
        add32(place, own.address);
        add32(place, 0);
        add(place, std::array<uint8_t, 2>{});

        for (const auto number : {wanted ? wanted->port : uint16_t{0}, is_known ? uint16_t{protocol_tcp} : uint16_t{0}})
        {
            place.push_back(static_cast<uint8_t>(number));
            place.push_back(static_cast<uint8_t>(number >> 8));
        }

        place.push_back(0);
        add32(place, own.router);
        add32(place, own.mask);

        auto behind = loader.behind;
        uefi::put_node(behind, messaging, uefi::device_path::subtype_ipv4, place);

        if (!own.name_servers.empty())
        {
            std::vector<uint8_t> servers(1);

            for (const auto server : own.name_servers)
            {
                add32(servers, server);
                servers.resize(servers.size() + 12);
            }

            uefi::put_node(behind, messaging, uefi::device_path::subtype_dns, servers);
        }

        // The specification does not say that the address ends with a zero. EDK II writes one, and Windows' boot
        // manager takes the last byte away.
        std::vector<uint8_t> page{loader.page.begin(), loader.page.end()};
        page.resize(is_known ? page.size() + 1 : 0);
        uefi::put_node(behind, messaging, uefi::device_path::subtype_uri, page);

        if (const auto path = this->find_protocol(loader.handle, uefi::guids::device_path))
        {
            this->uninstall_protocol(loader.handle, uefi::guids::device_path, *path);
        }

        this->install_protocol(
            loader.handle,
            uefi::guids::device_path,
            this->add_bus_path(std::pair{network_card::pci_device, uint8_t{0}}, behind)
        );
    }

    void uefi_emulator::impl::build_web_loader()
    {
        auto& loader = this->web_loader;
        loader.protocol = this->allocate_firmware(sizeof(uint64_t));

        constexpr std::array<std::string_view, 1> loader_names{"LoadFile"};
        std::map<std::string_view, handler> handlers{};

        handlers["LoadFile"] = [this](call& c) {
            if (c.arg(0) != this->web_loader.protocol || c.arg(1) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            return c.arg<uint8_t>(2) != 0 ? this->run_task(c, this->load_by_http(c.arg(3), c.arg(4)))
                                          : uefi::unsupported;
        };

        this->fill_table(loader.protocol, 0, "LoadFile", loader_names, handlers);
        this->name_web_loader();
        this->install_protocol(loader.handle, uefi::guids::load_file, loader.protocol);
    }

    void uefi_emulator::impl::build_http()
    {
        constexpr auto kind = child_kind::http;
        std::map<std::string_view, handler> handlers{};

        handlers["GetModeData"] = this->for_child(kind, [this](const network_child& child, call& c) {
            const auto access = c.arg(1) != 0 ? this->read<http::config>(c.arg(1)).access_point : 0;

            if (access == 0)
            {
                return uefi::invalid_parameter;
            }

            if (!child.configured)
            {
                return uefi::not_started;
            }

            auto told = child.http;
            told.access_point = access;
            this->write(c.arg(1), told);
            this->write(access, child.access);

            return uefi::success;
        });

        handlers["Configure"] = this->for_child(kind, [this](network_child& child, call& c) {
            return this->configure_http(child, c.arg(1));
        });

        handlers["Request"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->ask_server(child, c.arg(1));
        });

        handlers["Response"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            const auto place = c.arg(1) != 0 ? this->read<uint64_t>(c.arg(1) + offsetof(uefi::ip4::token, packet)) : 0;
            const auto message = place != 0 ? this->read<http::message>(place) : http::message{};

            if (place == 0 || (message.body_length != 0 && message.body == 0)
                || (message.data == 0 && message.body_length == 0))
            {
                return uefi::invalid_parameter;
            }

            if (child.web.at == web_exchange::step::nothing)
            {
                return uefi::access_denied;
            }

            const auto patience = child.http.timeout_milliseconds * millisecond;

            return this->begin_token(
                child,
                {
                    .place = c.arg(1),
                    .what = network_token::work::receive,
                    .until = patience != 0 ? this->machine_time() + patience : 0,
                }
            );
        });

        handlers["Cancel"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->cancel_tokens(child, c.arg(1), uefi::aborted);
        });

        handlers["Poll"] = this->for_ready_child(kind, [this](const network_child&, call& c) {
            return this->poll_network(c);
        });

        this->build_children_of(kind, "Http", http::names, handlers);
    }
}
