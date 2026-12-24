#include "../uefi_internal.hpp"
#include "uefi_packets.hpp"

#include <algorithm>

// EFI_TCP4_PROTOCOL (UEFI 2.10, 28.1).

namespace sogen
{
    namespace
    {
        namespace ip4 = uefi::ip4;
        using uefi::ip_stack;
        using namespace uefi::packets;

        constexpr uint64_t second = 1'000'000'000;
        constexpr uint64_t data_table = sizeof(ip4::tcp_data);

        ip4::tcp_state state_of(const ip_stack::connection& peer)
        {
            switch (peer.state)
            {
            case ip_stack::connection_state::opening:
                return ip4::tcp_state::syn_sent;

            case ip_stack::connection_state::open:
                return !peer.finishing ? ip4::tcp_state::established
                                       : (peer.finished ? ip4::tcp_state::fin_wait_2 : ip4::tcp_state::fin_wait_1);

            case ip_stack::connection_state::peer_finished:
                return peer.finishing ? ip4::tcp_state::last_ack : ip4::tcp_state::close_wait;

            default:
                return ip4::tcp_state::closed;
            }
        }

        // How a connection ended that goes on no more, or nothing while it does.
        std::optional<uefi::status> end_of(const ip_stack::connection& peer)
        {
            switch (peer.state)
            {
            case ip_stack::connection_state::refused:
                return uefi::connection_refused;
            case ip_stack::connection_state::reset:
                return uefi::connection_reset;
            case ip_stack::connection_state::timed_out:
                return uefi::timeout;
            case ip_stack::connection_state::closed:
                return uefi::connection_fin;
            default:
                return std::nullopt;
            }
        }
    }

    // Whether the other side has the first so many bytes of a child's connection.
    std::optional<uefi::status> uefi_emulator::impl::look_at_sending(const network_child& child, const uint64_t goal)
    {
        const auto* peer = this->network_stack.find_connection(child.connection);

        if (peer == nullptr)
        {
            return uefi::aborted;
        }

        if (const auto end = end_of(*peer))
        {
            return end;
        }

        return child.sent - peer->unconfirmed.size() >= goal && peer->state != ip_stack::connection_state::opening
            ? std::optional{uefi::success}
            : std::nullopt;
    }

    std::optional<uefi::status> uefi_emulator::impl::take_bytes(const network_child& child, const uint64_t token)
    {
        const auto* peer = this->network_stack.find_connection(child.connection);

        if (peer == nullptr)
        {
            return uefi::aborted;
        }

        if (peer->received.empty())
        {
            return peer->state == ip_stack::connection_state::peer_finished ? uefi::connection_fin : end_of(*peer);
        }

        const auto place = this->read<uint64_t>(token + ip4::token_data);
        auto wanted = this->read<ip4::tcp_data>(place);
        const auto data = this->network_stack.receive(child.connection, wanted.length, this->machine_time());
        size_t taken{};

        for (uint32_t i = 0; i < wanted.count; ++i)
        {
            const auto piece = place + data_table + i * sizeof(ip4::fragment);
            const auto [length, padding, buffer] = this->read<ip4::fragment>(piece);
            const auto part = std::min<size_t>(length, data.size() - taken);

            this->write_memory(buffer, data.data() + taken, part);
            this->write(piece + offsetof(ip4::fragment, length), static_cast<uint32_t>(part));
            taken += part;
        }

        wanted.flags = {};
        wanted.length = static_cast<uint32_t>(taken);
        this->write(place, wanted);

        return uefi::success;
    }

    std::optional<uefi::status> uefi_emulator::impl::look_at_tcp(network_child& child, network_token& token)
    {
        using work = network_token::work;

        // Nobody of the network ever opens a connection to the machine.
        if (token.what == work::accept)
        {
            return std::nullopt;
        }

        if (token.what == work::receive)
        {
            return this->take_bytes(child, token.place);
        }

        if (token.what != work::close)
        {
            return this->look_at_sending(child, token.goal);
        }

        const auto* peer = this->network_stack.find_connection(child.connection);

        const auto is_over = peer == nullptr || end_of(*peer)
            || (peer->finished && peer->state == ip_stack::connection_state::peer_finished
                && peer->unconfirmed.empty());

        if (!is_over)
        {
            return std::nullopt;
        }

        this->network_stack.abort(child.connection, this->machine_time());
        child.connection = 0;

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::configure_tcp(network_child& child, const uint64_t place)
    {
        if (place == 0)
        {
            this->settle_child(child);
            return uefi::success;
        }

        if (child.configured)
        {
            return uefi::access_denied;
        }

        const auto wanted = this->read<ip4::tcp_config>(place);
        const auto remote = get32(wanted.access.remote, 0);

        if (wanted.access.active != 0 && (remote == 0 || remote >= 0xE0000000 || wanted.access.remote_port == 0))
        {
            return uefi::invalid_parameter;
        }

        if (const auto status =
                this->take_address(wanted.access.default_address != 0, wanted.access.station, wanted.access.mask);
            status != uefi::success)
        {
            return status;
        }

        child.configured = true;
        child.tcp = wanted;
        child.options = wanted.options != 0 ? this->read<ip4::tcp_options>(wanted.options) : ip4::tcp_options{};
        child.port = wanted.access.station_port != 0 ? wanted.access.station_port : this->network_stack.free_port();

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::send_by(network_child& child, const uint64_t token)
    {
        const auto place = token != 0 ? this->read<uint64_t>(token + ip4::token_data) : 0;
        const auto* peer = this->network_stack.find_connection(child.connection);

        if (place == 0)
        {
            return uefi::invalid_parameter;
        }

        if (peer == nullptr || peer->finishing)
        {
            return uefi::access_denied;
        }

        const auto wanted = this->read<ip4::tcp_data>(place);

        const auto data = wanted.length != 0 ? this->gather(place + data_table, wanted.count, wanted.length)
                                             : std::nullopt;

        if (!data)
        {
            return uefi::invalid_parameter;
        }

        const auto status = this->begin_token(
            child, {.place = token, .what = network_token::work::send, .goal = child.sent + data->size()}, false
        );

        if (status == uefi::success)
        {
            child.sent += data->size();
            this->network_stack.send(child.connection, *data, this->machine_time());
            this->service_children();
        }

        return status;
    }

    uefi::status uefi_emulator::impl::close_connection(network_child& child, const uint64_t token)
    {
        if (this->network_stack.find_connection(child.connection) == nullptr
            || has_token(child, network_token::work::close))
        {
            return uefi::access_denied;
        }

        const auto status = this->begin_token(child, {.place = token, .what = network_token::work::close}, false);

        if (status != uefi::success)
        {
            return status;
        }

        if (this->read<uint8_t>(token + ip4::token_abort) != 0)
        {
            this->network_stack.abort(child.connection, this->machine_time());
        }
        else
        {
            this->network_stack.finish(child.connection, this->machine_time());
        }

        this->service_children();

        return uefi::success;
    }

    void uefi_emulator::impl::build_tcp()
    {
        constexpr auto kind = child_kind::tcp;

        using work = network_token::work;

        std::map<std::string_view, handler> handlers{};

        handlers["GetModeData"] = this->for_child(kind, [this](const network_child& child, call& c) {
            this->poll_network(c);

            if (c.arg(2) != 0 && !child.configured)
            {
                return uefi::not_started;
            }

            if (c.arg(1) != 0)
            {
                const auto* peer = this->network_stack.find_connection(child.connection);

                const auto idle = child.configured && child.tcp.access.active == 0 ? ip4::tcp_state::listen
                                                                                   : ip4::tcp_state::closed;

                this->write(c.arg(1), peer != nullptr ? state_of(*peer) : idle);
            }

            if (c.arg(2) != 0)
            {
                auto told = child.tcp;
                told.access.station = this->own_address();
                told.access.station_port = child.port;
                told.options = this->read<ip4::tcp_config>(c.arg(2)).options;

                this->write(c.arg(2), told);

                if (told.options != 0)
                {
                    this->write(told.options, child.options);
                }
            }

            this->write_lower_modes(c.arg(3), c.arg(4), c.arg(5));

            return uefi::success;
        });

        handlers["Configure"] = this->for_child(kind, [this](network_child& child, call& c) {
            return this->configure_tcp(child, c.arg(1));
        });

        handlers["Routes"] = this->for_ready_child(kind, [this](const network_child&, call& c) {
            return this->change_route(c.arg<uint8_t>(1) != 0, c.arg(2), c.arg(3), c.arg(4));
        });

        handlers["Connect"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            if (child.tcp.access.active == 0 || child.connection != 0)
            {
                return uefi::access_denied;
            }

            const auto now = this->machine_time();

            const auto until = child.options.connection_timeout != 0 ? now + child.options.connection_timeout * second
                                                                     : 0;

            const auto status = this->begin_token(
                child, {.place = c.arg(1), .what = work::connect, .until = until}, false
            );

            if (status == uefi::success)
            {
                child.sent = 0;
                this->network_stack.set_header(child.tcp.time_to_live, child.tcp.type_of_service);

                child.connection = this->network_stack.connect(
                    get32(child.tcp.access.remote, 0), child.tcp.access.remote_port, child.port, now
                );

                this->service_children();
            }

            return status;
        });

        handlers["Accept"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            if (child.tcp.access.active != 0)
            {
                return uefi::access_denied;
            }

            return c.arg(1) != 0 ? this->begin_token(child, {.place = c.arg(1), .what = work::accept})
                                 : uefi::invalid_parameter;
        });

        handlers["Transmit"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->send_by(child, c.arg(1));
        });

        handlers["Receive"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            const auto place = c.arg(1) != 0 ? this->read<uint64_t>(c.arg(1) + ip4::token_data) : 0;
            const auto wanted = place != 0 ? this->read<ip4::tcp_data>(place) : ip4::tcp_data{};

            if (wanted.length == 0 || wanted.count == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto* peer = this->network_stack.find_connection(child.connection);

            if (peer == nullptr)
            {
                return uefi::access_denied;
            }

            if (peer->state == ip_stack::connection_state::peer_finished && peer->received.empty())
            {
                return uefi::connection_fin;
            }

            return this->begin_token(child, {.place = c.arg(1), .what = work::receive});
        });

        handlers["Close"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return c.arg(1) != 0 ? this->close_connection(child, c.arg(1)) : uefi::invalid_parameter;
        });

        handlers["Cancel"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->cancel_tokens(child, c.arg(1), uefi::aborted);
        });

        handlers["Poll"] = this->for_child(kind, [this](const network_child&, call& c) {
            return this->poll_network(c);
        });

        this->build_children_of(kind, "Tcp4", ip4::tcp_names, handlers);
    }
}
