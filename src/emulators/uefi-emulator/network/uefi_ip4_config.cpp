#include "../uefi_internal.hpp"
#include "uefi_packets.hpp"

#include <algorithm>

// EFI_IP4_CONFIG2_PROTOCOL (UEFI 2.10, 28.5): the address of the card, and the way it comes to one.

namespace sogen
{
    namespace
    {
        namespace ip4 = uefi::ip4;
        namespace settings_of = uefi::ip4_config;
        namespace snp = uefi::simple_network;
        using uefi::ip_stack;
        using namespace uefi::packets;

        constexpr size_t most_servers = 16;

        template <typename T>
        std::vector<uint8_t> bytes_of(const T& value)
        {
            const auto raw = std::bit_cast<std::array<uint8_t, sizeof(T)>>(value);
            return {raw.begin(), raw.end()};
        }

        std::vector<uint8_t> list_of(const std::span<const uint32_t> addresses)
        {
            std::vector<uint8_t> list{};

            for (const auto address : addresses)
            {
                add32(list, address);
            }

            return list;
        }
    }

    // The settings are there without a child as well: the first who asks for one, or for an address, opens the network
    // for good.
    uefi::status uefi_emulator::impl::open_address_settings()
    {
        if (this->addressing.opened && this->packet_driver.memory != 0)
        {
            return uefi::success;
        }

        const auto status = this->open_own_network();
        this->addressing.opened = status == uefi::success;

        return status;
    }

    std::vector<uint8_t> uefi_emulator::impl::interface_information()
    {
        const auto& now = this->network_stack.configuration();
        const auto card = this->read<snp::mode_data>(this->packet_driver.mode);
        const auto known = this->routes();

        settings_of::interface_info told{
            .name = {u'e', u't', u'h', u'0'},
            .type = card.interface_type,
            .address_size = card.hardware_address_size,
        };

        std::copy_n(card.current.begin(), std::min(told.card.size(), card.current.size()), told.card.begin());
        told.station = this->own_address();
        std::ranges::copy(list_of(std::array{now.mask}), told.mask.begin());
        told.route_table_size = static_cast<uint32_t>(known.size() * sizeof(ip4::route));

        auto data = bytes_of(told);

        // The table is behind what leads to it.
        for (const auto& entry : known)
        {
            add(data, bytes_of(entry));
        }

        return data;
    }

    std::optional<std::vector<uint8_t>> uefi_emulator::impl::address_setting(const settings_of::data_type type)
    {
        const auto& now = this->network_stack.configuration();

        switch (type)
        {
        case settings_of::data_type::interface_info:
            return this->interface_information();
        case settings_of::data_type::policy:
            return bytes_of(this->addressing.policy);
        case settings_of::data_type::manual_address:
            return now.address != 0 ? std::optional{list_of(std::array{now.address, now.mask})} : std::nullopt;
        case settings_of::data_type::gateway:
            return now.router != 0 ? std::optional{list_of(std::array{now.router})} : std::nullopt;
        case settings_of::data_type::name_server:
            return !now.name_servers.empty() ? std::optional{list_of(now.name_servers)} : std::nullopt;
        default:
            return std::nullopt;
        }
    }

    uefi::status uefi_emulator::impl::set_address_setting(
        const settings_of::data_type type,
        const std::span<const uint8_t> data
    )
    {
        const auto is_static = this->addressing.policy == settings_of::policy_static;
        auto now = this->network_stack.configuration();

        switch (type)
        {
        case settings_of::data_type::policy: {
            uint32_t policy{};

            if (data.size() != sizeof(policy))
            {
                return uefi::bad_buffer_size;
            }

            std::memcpy(&policy, data.data(), sizeof(policy));

            if (policy > settings_of::policy_dhcp)
            {
                return uefi::invalid_parameter;
            }

            if (policy != this->addressing.policy)
            {
                this->addressing.policy = policy;
                this->addressing.asked = false;
                this->network_stack.configure({});
            }

            if (this->network_stack.configuration().address == 0)
            {
                this->ask_for_address();
            }

            break;
        }

        case settings_of::data_type::manual_address:
            if (data.size() != sizeof(settings_of::manual_address))
            {
                return uefi::bad_buffer_size;
            }

            if (!is_static)
            {
                return uefi::write_protected;
            }

            this->network_stack.configure({.router = now.router, .name_servers = now.name_servers});

            if (const auto status = this->take_address(
                    false, {data[0], data[1], data[2], data[3]}, {data[4], data[5], data[6], data[7]}
                );
                status != uefi::success)
            {
                this->network_stack.configure(now);
                return status;
            }

            break;

        case settings_of::data_type::gateway:
        case settings_of::data_type::name_server: {
            const auto is_gateway = type == settings_of::data_type::gateway;

            if (data.empty() || data.size() % sizeof(uint32_t) != 0 || data.size() > most_servers * sizeof(uint32_t))
            {
                return uefi::bad_buffer_size;
            }

            if (!is_static)
            {
                return uefi::write_protected;
            }

            std::vector<uint32_t> addresses{};

            for (size_t at = 0; at < data.size(); at += sizeof(uint32_t))
            {
                addresses.push_back(get32(data, at));
            }

            if (is_gateway)
            {
                now.router = addresses.front();
            }
            else
            {
                now.name_servers = std::move(addresses);
            }

            this->network_stack.configure(now);
            break;
        }

        case settings_of::data_type::interface_info:
            return uefi::write_protected;

        default:
            return uefi::unsupported;
        }

        this->note_address_change(type);

        return uefi::success;
    }

    void uefi_emulator::impl::build_address_settings()
    {
        const auto protocol = this->allocate_firmware(settings_of::names.size() * sizeof(uint64_t));
        this->address_settings = protocol;

        const auto with_network = [this, protocol](handler function) -> handler {
            return [this, protocol, function = std::move(function)](call& c) {
                if (c.arg(0) != protocol)
                {
                    return uefi::invalid_parameter;
                }

                auto status = this->open_address_settings();

                if (status == uefi::success)
                {
                    this->poll_network(c);
                    status = function(c);
                }

                c.deferred = true;
                this->run_notifications({answer{status}});

                return status;
            };
        };

        std::map<std::string_view, handler> handlers{};

        handlers["SetData"] = with_network([this](call& c) {
            constexpr uint64_t most = 0x100;

            if (c.arg(3) == 0 || c.arg(2) > most)
            {
                return c.arg(3) == 0 ? uefi::invalid_parameter : uefi::bad_buffer_size;
            }

            std::vector<uint8_t> data(static_cast<size_t>(c.arg(2)));
            this->read_memory(c.arg(3), data.data(), data.size());

            return this->set_address_setting(static_cast<settings_of::data_type>(c.arg<uint32_t>(1)), data);
        });

        handlers["GetData"] = with_network([this](call& c) {
            const auto type = static_cast<settings_of::data_type>(c.arg<uint32_t>(1));

            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto room = this->read<uint64_t>(c.arg(2));

            if (room != 0 && c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            auto data = this->address_setting(type);

            if (!data)
            {
                return type < settings_of::data_type::count ? uefi::not_found : uefi::unsupported;
            }

            this->write<uint64_t>(c.arg(2), data->size());

            if (room < data->size())
            {
                return uefi::buffer_too_small;
            }

            if (type == settings_of::data_type::interface_info && data->size() > sizeof(settings_of::interface_info))
            {
                const auto table = c.arg(3) + sizeof(settings_of::interface_info);
                std::memcpy(data->data() + offsetof(settings_of::interface_info, route_table), &table, sizeof(table));
            }

            this->write_memory(c.arg(3), data->data(), data->size());

            return uefi::success;
        });

        handlers["RegisterDataNotify"] = with_network([this](call& c) {
            const auto kind = c.arg<uint32_t>(1);

            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            if (kind >= static_cast<uint32_t>(settings_of::data_type::count))
            {
                return uefi::unsupported;
            }

            const address_notify wanted{.kind = kind, .event = c.arg(2)};

            if (std::ranges::find(this->addressing.notifies, wanted) != this->addressing.notifies.end())
            {
                return uefi::access_denied;
            }

            this->addressing.notifies.push_back(wanted);

            return uefi::success;
        });

        handlers["UnregisterDataNotify"] = with_network([this](call& c) {
            const auto removed = std::erase(
                this->addressing.notifies, address_notify{.kind = c.arg<uint32_t>(1), .event = c.arg(2)}
            );

            return c.arg(2) == 0 ? uefi::invalid_parameter : (removed != 0 ? uefi::success : uefi::not_found);
        });

        this->fill_table(protocol, 0, "Ip4Config2", settings_of::names, handlers);
        this->install_protocol(this->network_handle, uefi::guids::ip4_config2, protocol);
    }
}
