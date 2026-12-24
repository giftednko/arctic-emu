#include "../uefi_internal.hpp"
#include "uefi_packets.hpp"

#include <algorithm>

// EFI_DNS4_PROTOCOL (UEFI 2.10, 29.3): the addresses of a name.

namespace sogen
{
    namespace
    {
        namespace dns = uefi::dns;
        namespace ip4 = uefi::ip4;
        using uefi::ip_stack;
        using namespace uefi::packets;

        constexpr size_t longest_name = 253;
        constexpr size_t most_servers = 16;
    }

    // A text of the program's in letters that a name of the Internet can have, or nothing where it has others.
    std::optional<std::string> uefi_emulator::impl::plain_text(const uint64_t place, const size_t longest) const
    {
        std::string text{};

        for (char16_t letter{};
             this->try_read_memory(place + text.size() * sizeof(letter), &letter, sizeof(letter)) && letter != 0;)
        {
            if (letter <= u' ' || letter > u'~' || text.size() == longest)
            {
                return std::nullopt;
            }

            text += static_cast<char>(letter);
        }

        return text.empty() ? std::nullopt : std::optional{std::move(text)};
    }

    uefi::status uefi_emulator::impl::configure_dns(network_child& child, const uint64_t place)
    {
        if (place == 0)
        {
            this->settle_child(child);
            return uefi::success;
        }

        if (child.configured)
        {
            return uefi::already_started;
        }

        const auto wanted = this->read<dns::config>(place);

        if (wanted.server_count > most_servers || (wanted.server_count != 0 && wanted.servers == 0))
        {
            return uefi::invalid_parameter;
        }

        if (const auto status = this->take_address(wanted.default_setting != 0, wanted.station, wanted.mask);
            status != uefi::success)
        {
            return status;
        }

        for (uint64_t i = 0; i < wanted.server_count; ++i)
        {
            child.name_servers.push_back(get32(this->read<ip4::address>(wanted.servers + i * sizeof(ip4::address)), 0));
        }

        child.configured = true;
        child.dns = wanted;

        return uefi::success;
    }

    std::optional<uefi::status> uefi_emulator::impl::look_at_dns(network_child&, network_token& token)
    {
        const auto id = static_cast<uint32_t>(token.goal);
        const auto* asked = this->network_stack.question(id);

        if (asked == nullptr)
        {
            return uefi::aborted;
        }

        if (asked->how == ip_stack::progress::under_way)
        {
            return std::nullopt;
        }

        auto status = asked->how == ip_stack::progress::timed_out ? uefi::timeout : uefi::not_found;

        if (asked->how == ip_stack::progress::done && !asked->addresses.empty())
        {
            std::vector<uint8_t> list{};

            for (const auto address : asked->addresses)
            {
                add32(list, address);
            }

            const auto answer = this->allocate_pool(uefi::boot_services_data, sizeof(dns::addresses));
            const auto place = this->hand_out_bytes(list);

            status = answer != 0 && place != 0 ? uefi::success : uefi::out_of_resources;

            if (status == uefi::success)
            {
                this->write(
                    answer, dns::addresses{.count = static_cast<uint32_t>(asked->addresses.size()), .list = place}
                );

                this->write(token.place + offsetof(dns::token, answer), answer);
            }
        }

        this->network_stack.forget_question(id);

        return status;
    }

    void uefi_emulator::impl::build_dns()
    {
        constexpr auto kind = child_kind::dns;
        std::map<std::string_view, handler> handlers{};

        handlers["GetModeData"] = this->for_ready_child(kind, [this](const network_child& child, call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto& servers = child.name_servers.empty() ? this->network_stack.configuration().name_servers
                                                             : child.name_servers;

            std::vector<uint8_t> list{};

            for (const auto server : servers)
            {
                add32(list, server);
            }

            this->write(
                c.arg(1),
                dns::mode{
                    .configured = child.dns,
                    .server_count = static_cast<uint32_t>(servers.size()),
                    .servers = !list.empty() ? this->hand_out_bytes(list) : 0,
                }
            );

            return uefi::success;
        });

        handlers["Configure"] = this->for_child(kind, [this](network_child& child, call& c) {
            return this->configure_dns(child, c.arg(1));
        });

        handlers["HostNameToIp"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            const auto name = c.arg(1) != 0 ? this->plain_text(c.arg(1), longest_name) : std::nullopt;

            if (!name || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto id = this->network_stack.ask_for_name(*name, this->machine_time(), child.name_servers);

            const auto status = this->begin_token(
                child, {.place = c.arg(2), .what = network_token::work::ask, .goal = id}
            );

            if (status != uefi::success)
            {
                this->network_stack.forget_question(id);
            }

            return status;
        });

        handlers["Poll"] = this->for_ready_child(kind, [this](const network_child&, call& c) {
            return this->poll_network(c);
        });

        handlers["Cancel"] = this->for_ready_child(kind, [this](network_child& child, call& c) {
            return this->cancel_tokens(child, c.arg(1), uefi::aborted);
        });

        this->build_children_of(kind, "Dns4", dns::names, handlers);
    }
}
