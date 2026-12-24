#include "../uefi_internal.hpp"
#include "uefi_packets.hpp"

#include <algorithm>
#include <ranges>

// What the protocols between SimpleNetwork and the programs have in common: their service bindings (UEFI 2.10, 11.6),
// the tokens of what is under way, and the machine's address.

namespace sogen
{
    namespace
    {
        namespace ip4 = uefi::ip4;
        namespace snp = uefi::simple_network;
        using uefi::ip_stack;
        using namespace uefi::packets;

        constexpr std::array bindings{
            uefi::guids::udp4_binding,
            uefi::guids::tcp4_binding,
            uefi::guids::dns4_binding,
            uefi::guids::http_binding,
            uefi::guids::managed_network_binding,
        };

        constexpr std::array protocols{
            uefi::guids::udp4,
            uefi::guids::tcp4,
            uefi::guids::dns4,
            uefi::guids::http,
            uefi::guids::managed_network,
        };

        constexpr std::array function_counts{
            ip4::udp_names.size(),
            ip4::tcp_names.size(),
            uefi::dns::names.size(),
            uefi::http::names.size(),
            uefi::managed_network::names.size(),
        };

        constexpr uint64_t token_status = 8;

        bool is_for_one(const uint32_t address)
        {
            return address != 0 && address < 0xE0000000;
        }

        bool is_mask(const uint32_t mask)
        {
            return mask != 0 && (~mask & (~mask + 1)) == 0;
        }

        ip4::address address_of(const uint32_t value)
        {
            return {
                static_cast<uint8_t>(value >> 24),
                static_cast<uint8_t>(value >> 16),
                static_cast<uint8_t>(value >> 8),
                static_cast<uint8_t>(value),
            };
        }
    }

    // --[ Children
    // ]-------------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::build_network_children(const uint64_t handle)
    {
        this->network_handle = handle;
        this->build_udp();
        this->build_tcp();
        this->build_dns();
        this->build_http();
        this->build_managed_network();
        this->build_address_settings();
    }

    void uefi_emulator::impl::build_children_of(
        const child_kind kind,
        const std::string_view name,
        const std::span<const std::string_view> names,
        const std::map<std::string_view, handler>& handlers
    )
    {
        const auto place = static_cast<size_t>(kind);
        this->child_tables[place] = this->allocate_firmware(names.size() * sizeof(uint64_t));
        this->fill_table(this->child_tables[place], 0, name, names, handlers);

        const auto binding = this->allocate_firmware(ip4::binding::size);
        this->child_bindings[place] = binding;

        std::map<std::string_view, handler> functions{};

        functions["CreateChild"] = [this, binding, kind](call& c) {
            return c.arg(0) == binding && c.arg(1) != 0 ? this->make_child(kind, c.arg(1)) : uefi::invalid_parameter;
        };

        functions["DestroyChild"] = [this, binding, kind](call& c) {
            return c.arg(0) == binding && c.arg(1) != 0 ? this->remove_child(kind, c.arg(1)) : uefi::invalid_parameter;
        };

        this->fill_table(binding, 0, std::string{name} + "ServiceBinding", ip4::binding::names, functions);
        this->install_protocol(this->network_handle, bindings[place], binding);
    }

    uefi::status uefi_emulator::impl::make_child(const child_kind kind, const uint64_t handle_place)
    {
        const auto place = static_cast<size_t>(kind);
        auto handle = this->read<uint64_t>(handle_place);

        if (handle != 0 && (!this->handles.contains(handle) || this->find_protocol(handle, protocols[place])))
        {
            return uefi::invalid_parameter;
        }

        const auto size = function_counts[place] * sizeof(uint64_t);
        const auto protocol = this->try_allocate_firmware(size);

        if (protocol == 0)
        {
            return uefi::out_of_resources;
        }

        if (const auto status = this->open_own_network(); status != uefi::success)
        {
            this->free_pool(protocol);
            return status;
        }

        for (uint64_t at = 0; at < size; at += sizeof(uint64_t))
        {
            this->write(protocol + at, this->read<uint64_t>(this->child_tables[place] + at));
        }

        this->install_protocol(handle, protocols[place], protocol);
        this->network_children[protocol] = network_child{.kind = kind, .handle = handle};
        this->write(handle_place, handle);

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::remove_child(const child_kind kind, const uint64_t handle)
    {
        const auto& id = protocols[static_cast<size_t>(kind)];
        const auto protocol = this->handles.contains(handle) ? this->find_protocol(handle, id) : std::nullopt;
        auto* child = protocol ? this->child_of(*protocol, kind) : nullptr;

        if (child == nullptr)
        {
            return this->handles.contains(handle) ? uefi::unsupported : uefi::invalid_parameter;
        }

        if (const auto status = this->uninstall_protocol(handle, id, *protocol); status != uefi::success)
        {
            return status;
        }

        this->settle_child(*child);
        this->network_children.erase(*protocol);

        if (kind == child_kind::managed && this->packet_driver.memory != 0)
        {
            this->open_card_for_children();
        }

        this->free_pool(*protocol);
        this->close_own_network();
        this->service_children();

        return uefi::success;
    }

    uefi_emulator::impl::network_child* uefi_emulator::impl::child_of(const uint64_t protocol, const child_kind kind)
    {
        const auto found = this->network_children.find(protocol);
        return found != this->network_children.end() && found->second.kind == kind ? &found->second : nullptr;
    }

    uefi_emulator::impl::handler uefi_emulator::impl::for_child(
        const child_kind kind,
        std::function<uefi::status(network_child&, call&)> function
    )
    {
        return [this, kind, function = std::move(function)](call& c) {
            auto* child = this->child_of(c.arg(0), kind);

            if (child == nullptr)
            {
                return uefi::invalid_parameter;
            }

            const auto status = this->packet_driver.memory == 0 ? uefi::device_error : function(*child, c);

            c.deferred = true;
            this->run_notifications({answer{status}});

            return status;
        };
    }

    uefi_emulator::impl::handler uefi_emulator::impl::for_ready_child(
        const child_kind kind,
        std::function<uefi::status(network_child&, call&)> function
    )
    {
        return this->for_child(kind, [function = std::move(function)](network_child& child, call& c) {
            return child.configured ? function(child, c) : uefi::not_started;
        });
    }

    // Everything a child has under way ends, and it is as it was made.
    void uefi_emulator::impl::settle_child(network_child& child)
    {
        this->cancel_tokens(child, 0, uefi::aborted);

        const auto has_same_port = [&child](const network_child& other) {
            return &other != &child && other.kind == child_kind::udp && other.configured && other.port == child.port;
        };

        const auto takes_every_port = [&child](const network_child& other) {
            return &other != &child && other.kind == child_kind::udp && other.configured && other.udp.any_port != 0;
        };

        const auto others = this->network_children | std::views::values;

        if (child.kind == child_kind::udp && child.configured && std::ranges::none_of(others, has_same_port))
        {
            this->network_stack.close_port(child.port);
        }

        if (child.kind == child_kind::udp && child.udp.any_port != 0 && std::ranges::none_of(others, takes_every_port))
        {
            this->network_stack.close_port(ip_stack::every_port);
        }

        if (child.connection != 0)
        {
            this->network_stack.abort(child.connection, this->machine_time());
        }

        child = network_child{.kind = child.kind, .handle = child.handle};
    }

    // --[ Tokens
    // ]---------------------------------------------------------------------------------------------------------

    uefi::status uefi_emulator::impl::begin_token(network_child& child, const network_token token, const bool looks)
    {
        const auto event = this->read<uint64_t>(token.place);

        if (event == 0)
        {
            return uefi::invalid_parameter;
        }

        const auto is_the_same = [&](const network_token& other) {
            return other.place == token.place || this->read<uint64_t>(other.place) == event;
        };

        if (std::ranges::any_of(child.tokens, is_the_same))
        {
            return uefi::access_denied;
        }

        this->write(token.place + token_status, uefi::not_ready);
        child.tokens.push_back(token);

        if (looks)
        {
            this->service_children();
        }

        return uefi::success;
    }

    bool uefi_emulator::impl::has_token(const network_child& child, const network_token::work what)
    {
        return std::ranges::find(child.tokens, what, &network_token::what) != child.tokens.end();
    }

    void uefi_emulator::impl::end_token(const network_token& token, const uefi::status status)
    {
        this->write(token.place + token_status, status);
        this->signal_event(this->read<uint64_t>(token.place));
    }

    // The token at `place`, or all of them for none.
    uefi::status uefi_emulator::impl::cancel_tokens(
        network_child& child,
        const uint64_t place,
        const uefi::status status
    )
    {
        const auto is_meant = [place](const network_token& token) {
            return place == 0 || token.place == place;
        };

        auto ended = child.tokens | std::views::filter(is_meant);
        const auto found = !std::ranges::empty(ended);

        for (const auto& token : ended)
        {
            if (token.what == network_token::work::ask)
            {
                this->network_stack.forget_question(static_cast<uint32_t>(token.goal));
            }

            this->end_token(token, status);
        }

        std::erase_if(child.tokens, is_meant);

        return found || place == 0 ? uefi::success : uefi::not_found;
    }

    std::optional<uefi::status> uefi_emulator::impl::look_at(network_child& child, network_token& token)
    {
        switch (child.kind)
        {
        case child_kind::udp:
            return this->look_at_udp(child, token);
        case child_kind::tcp:
            return this->look_at_tcp(child, token);
        case child_kind::dns:
            return this->look_at_dns(child, token);
        case child_kind::http:
            return this->look_at_http(child, token);
        case child_kind::managed:
            return this->look_at_managed(child, token);
        }

        return uefi::aborted;
    }

    void uefi_emulator::impl::look_after(network_child& child)
    {
        const auto now = this->machine_time();
        std::erase_if(child.came, [now](const kept_datagram& kept) { return kept.until != 0 && kept.until <= now; });

        std::erase_if(child.tokens, [&](network_token& token) {
            auto status = this->look_at(child, token);

            if (!status && token.until != 0 && token.until <= now)
            {
                status = uefi::timeout;
            }

            if (status)
            {
                this->end_token(token, *status);
            }

            return status.has_value();
        });
    }

    void uefi_emulator::impl::service_children()
    {
        this->service_own_network();

        const auto& lease = this->network_stack.address_lease();

        if (this->addressing.asked && lease.how != ip_stack::progress::under_way)
        {
            this->addressing.asked = false;

            if (lease.how == ip_stack::progress::done)
            {
                this->network_stack.configure(lease.offered);
                this->note_address_change(uefi::ip4_config::data_type::manual_address);
            }
        }

        this->hand_out_datagrams();

        for (auto& child : this->network_children | std::views::values)
        {
            this->look_after(child);
        }

        if (!this->frames_to_send.empty())
        {
            this->service_own_network();
        }

        constexpr uint64_t clock_unit = 100;

        const auto* card = this->driven_card();
        const auto has_users = !this->network_children.empty() || this->addressing.opened;

        auto next = has_users && card != nullptr && this->packet_driver.memory != 0
            ? std::min(card->next_event().value_or(UINT64_MAX), this->network_stack.next_event().value_or(UINT64_MAX))
            : UINT64_MAX;

        for (const auto& token : this->network_children | std::views::values
                 | std::views::transform(&network_child::tokens) | std::views::join)
        {
            next = token.until != 0 ? std::min(next, token.until) : next;
        }

        this->network_due = next != UINT64_MAX ? std::max(next, this->machine_time() + clock_unit) : 0;
        this->end_stretch_for_timers();
    }

    uefi::status uefi_emulator::impl::poll_network(call&)
    {
        this->pass_a_moment();
        this->fire_due_timers();
        this->service_children();

        return uefi::success;
    }

    // --[ The program's data
    // ]---------------------------------------------------------------------------------------------

    // The pieces of a table put together, or nothing where they are not as long as is said.
    std::optional<std::vector<uint8_t>> uefi_emulator::impl::gather(
        const uint64_t table,
        const uint32_t count,
        const uint32_t length
    ) const
    {
        std::vector<uint8_t> data{};

        for (uint32_t i = 0; i < count; ++i)
        {
            const auto piece = this->read<ip4::fragment>(table + i * sizeof(ip4::fragment));

            if (piece.length == 0 || piece.buffer == 0 || piece.length > length - data.size()
                || piece.length > this->ram_top)
            {
                return std::nullopt;
            }

            const auto before = data.size();
            data.resize(before + piece.length);
            this->read_memory(piece.buffer, data.data() + before, piece.length);
        }

        return data.size() == length ? std::optional{std::move(data)} : std::nullopt;
    }

    std::string uefi_emulator::impl::letters_at(const uint64_t place, const size_t longest) const
    {
        std::string text{};
        char letter{};

        while (text.size() < longest && this->try_read_memory(place + text.size(), &letter, sizeof(letter))
               && letter != 0)
        {
            text += letter;
        }

        return text;
    }

    // An event that a program signals to give data back.
    uint64_t uefi_emulator::impl::event_that_recycles(const uint64_t data)
    {
        const auto handle = this->allocate_firmware(0x10);
        this->events[handle] = event{};
        this->data_to_recycle[handle] = data;

        return handle;
    }

    bool uefi_emulator::impl::recycle(const uint64_t event)
    {
        const auto data = this->data_to_recycle.extract(event);

        if (data.empty())
        {
            return false;
        }

        this->free_pool(data.mapped());
        this->events.erase(event);

        return true;
    }

    // --[ The machine's address
    // ]------------------------------------------------------------------------------------------

    void uefi_emulator::impl::ask_for_address()
    {
        if (!this->addressing.asked && this->addressing.policy == uefi::ip4_config::policy_dhcp)
        {
            this->addressing.asked = true;
            this->network_stack.ask_for_address({}, this->machine_time());
            this->service_children();
        }
    }

    uefi::status uefi_emulator::impl::take_address(
        const bool by_default,
        const ip4::address& station,
        const ip4::address& mask
    )
    {
        // The address stays when the child goes.
        if (const auto status = this->open_address_settings(); status != uefi::success)
        {
            return status;
        }

        auto now = this->network_stack.configuration();

        if (by_default)
        {
            if (now.address == 0)
            {
                this->ask_for_address();
            }

            return this->network_stack.configuration().address != 0 ? uefi::success : uefi::no_mapping;
        }

        const auto wanted = get32(station, 0);

        if (!is_for_one(wanted) || !is_mask(get32(mask, 0)))
        {
            return uefi::invalid_parameter;
        }

        if (now.address != 0 && now.address != wanted)
        {
            this->log.warn("A program wants a second address for the network card, which the firmware does not have\n");
            return uefi::invalid_parameter;
        }

        now.address = wanted;
        now.mask = get32(mask, 0);
        this->network_stack.configure(now);

        return uefi::success;
    }

    void uefi_emulator::impl::note_address_change(const uefi::ip4_config::data_type type)
    {
        for (const auto& [kind, event] : this->addressing.notifies)
        {
            if (kind == static_cast<uint32_t>(type))
            {
                this->signal_event(event);
            }
        }
    }

    ip4::address uefi_emulator::impl::own_address() const
    {
        return address_of(this->network_stack.configuration().address);
    }

    std::vector<ip4::route> uefi_emulator::impl::routes() const
    {
        const auto& now = this->network_stack.configuration();
        std::vector<ip4::route> known{};

        if (now.address != 0)
        {
            known.push_back({.subnet = address_of(now.address & now.mask), .mask = address_of(now.mask)});
        }

        if (now.router != 0)
        {
            known.push_back({.gateway = address_of(now.router)});
        }

        return known;
    }

    uint64_t uefi_emulator::impl::hand_out_bytes(const std::span<const uint8_t> data)
    {
        const auto place = this->allocate_pool(uefi::boot_services_data, data.size());

        if (place != 0)
        {
            this->emu.write_memory(place, data.data(), data.size());
        }

        return place;
    }

    void uefi_emulator::impl::write_ip_mode(const uint64_t place)
    {
        constexpr uint32_t most_behind_header = 1480;

        const auto& now = this->network_stack.configuration();
        const auto known = this->routes();
        ip4::ip_mode mode{.is_started = 1, .most_packet_size = most_behind_header};

        mode.config.default_address = 1;
        mode.config.station = address_of(now.address);
        mode.config.mask = address_of(now.mask);
        mode.config.time_to_live = 64;
        mode.is_configured = now.address != 0 ? 1 : 0;

        if (!known.empty())
        {
            mode.route_count = static_cast<uint32_t>(known.size());

            mode.route_table = this->hand_out_bytes(
                {reinterpret_cast<const uint8_t*>(known.data()), known.size() * sizeof(ip4::route)}
            );
        }

        this->write(place, mode);
    }

    void uefi_emulator::impl::write_card_mode(const uint64_t place)
    {
        this->write(place, this->read<snp::mode_data>(this->packet_driver.mode));
    }

    void uefi_emulator::impl::write_lower_modes(
        const uint64_t ip_place,
        const uint64_t managed_place,
        const uint64_t card_place
    )
    {
        if (ip_place != 0)
        {
            this->write_ip_mode(ip_place);
        }

        if (managed_place != 0)
        {
            this->write(
                managed_place,
                ip4::managed_config{.protocol_filter = type_ipv4, .unicast = 1, .broadcast = 1, .flush_on_reset = 1}
            );
        }

        if (card_place != 0)
        {
            this->write_card_mode(card_place);
        }
    }

    uefi::status uefi_emulator::impl::change_route(
        const bool deletes,
        const uint64_t subnet,
        const uint64_t mask,
        const uint64_t gateway
    )
    {
        if (subnet == 0 || mask == 0 || gateway == 0)
        {
            return uefi::invalid_parameter;
        }

        auto now = this->network_stack.configuration();
        const auto to = get32(this->read<ip4::address>(subnet), 0);
        const auto bits = get32(this->read<ip4::address>(mask), 0);
        const auto through = get32(this->read<ip4::address>(gateway), 0);

        if ((bits != 0 && !is_mask(bits)) || (to & ~bits) != 0
            || (!deletes && ((through ^ now.address) & now.mask) != 0))
        {
            return uefi::invalid_parameter;
        }

        const auto is_everything = to == 0 && bits == 0;
        const auto is_known = is_everything && through != 0 && through == now.router;

        if (deletes != is_known)
        {
            return deletes ? uefi::not_found : uefi::access_denied;
        }

        if (!is_everything)
        {
            return uefi::out_of_resources;
        }

        return this->set_router(deletes ? 0 : through);
    }

    uefi::status uefi_emulator::impl::set_router(const uint32_t router)
    {
        auto now = this->network_stack.configuration();
        now.router = router;
        this->network_stack.configure(now);
        this->note_address_change(uefi::ip4_config::data_type::gateway);

        return uefi::success;
    }
}
