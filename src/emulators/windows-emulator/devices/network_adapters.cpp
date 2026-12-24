#include "../std_include.hpp"
#include "network_adapters.hpp"

#include "../hardware/hardware_profile.hpp"
#include "../windows_emulator.hpp"

namespace sogen::network_adapters
{
    namespace
    {
        using module_id = std::array<uint8_t, 24>;
        using bytes = std::vector<uint8_t>;

        // The modules of the network store are told apart by one byte of their identifier.
        constexpr module_id make_module(const uint8_t kind)
        {
            return {
                0x18, 0,    0,    0,    1,    0,    0,    0,    kind, 0x4A, 0x00, 0xEB,
                0x1A, 0x9B, 0xD4, 0x11, 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xBC,
            };
        }

        constexpr auto ndis_module = make_module(0x11);
        constexpr auto ipv4_module = make_module(0x00);
        constexpr auto ipv6_module = make_module(0x01);

        constexpr uint32_t ndis_interface_table = 0;
        constexpr uint32_t ndis_interface_table_v2 = 1;
        constexpr uint32_t ndis_index_table = 2;
        constexpr uint32_t ndis_compartment_table = 7;
        constexpr uint32_t ndis_global_table = 8;
        constexpr uint32_t ndis_guid_table = 11;

        constexpr uint32_t ip_best_route_table = 0;
        constexpr uint32_t ip_compartment_table = 2;
        constexpr uint32_t ip_global_table = 6;
        constexpr uint32_t ip_interface_table = 7;
        constexpr uint32_t ip_unicast_table = 10;
        constexpr uint32_t ip_forward_table = 16;

        constexpr uint32_t loopback_index = 1;
        constexpr uint32_t ethernet_index = 6;

        // An interface's locally unique identifier: its type, and its number among the interfaces of the type.
        constexpr uint64_t loopback_luid = 0x0018000000000000ULL;
        constexpr uint64_t ethernet_luid = 0x0006008000000000ULL;

        constexpr uint32_t type_ethernet = 6;
        constexpr uint32_t type_loopback = 24;
        constexpr uint32_t mtu = 1500;
        constexpr uint64_t ethernet_speed = 1000000000ULL;
        constexpr uint64_t loopback_speed = 1073741824ULL;

        // The one network compartment there is. iphlpapi lists the interfaces of the caller's compartment.
        constexpr uint32_t compartment_id = 1;

        constexpr auto status_not_found = static_cast<NTSTATUS>(0xC0000225);

        struct row
        {
            bytes key{};
            bytes rw{};
            bytes dynamic{};
            bytes statics{};

            const bytes& column(const size_t index) const
            {
                switch (index)
                {
                case 0:
                    return this->key;
                case 1:
                    return this->rw;
                case 2:
                    return this->dynamic;
                default:
                    return this->statics;
                }
            }
        };

        using table = std::vector<row>;

        template <typename T>
        void put(bytes& data, const size_t offset, const T value)
        {
            memcpy(data.data() + offset, &value, sizeof(value));
        }

        template <typename T>
        bytes as_bytes(const T value)
        {
            bytes data(sizeof(value));
            memcpy(data.data(), &value, sizeof(value));

            return data;
        }

        // IF_COUNTED_STRING: the length in bytes, then room for 257 characters.
        void put_string(bytes& data, const size_t offset, const std::u16string_view text)
        {
            put<uint16_t>(data, offset, static_cast<uint16_t>(text.size() * sizeof(char16_t)));
            memcpy(data.data() + offset + 2, text.data(), text.size() * sizeof(char16_t));
        }

        // IF_PHYSICAL_ADDRESS: the length, then room for 32 bytes.
        void put_address(bytes& data, const size_t offset, const std::span<const uint8_t> address)
        {
            put<uint16_t>(data, offset, static_cast<uint16_t>(address.size()));

            if (!address.empty())
            {
                memcpy(data.data() + offset + 2, address.data(), address.size());
            }
        }

        struct network_interface
        {
            uint64_t luid{};
            uint32_t index{};
            uint32_t type{};
            std::u16string_view alias{};
            std::u16string_view description{};
            hardware_profile::guid_bytes guid{};
            std::span<const uint8_t> address{};
            uint32_t access{};
            uint32_t flags{};
            uint32_t medium{};
            uint32_t physical_medium{};
            bool connector{};
            uint64_t speed{};

            // What a physical adapter has set and a software interface has not.
            uint32_t capabilities{};

            bool is_loopback() const
            {
                return this->type == type_loopback;
            }
        };

        struct machine_network
        {
            // The network every interface is on, and the loopback interface's identifier: made when Windows was set up,
            // on a machine that had no adapter yet to take a node number from.
            hardware_profile::guid_bytes network{};
            hardware_profile::guid_bytes loopback{};
            std::array<network_interface, 2> interfaces{};
            std::array<uint8_t, 4> address{};
            std::array<uint8_t, 4> gateway{};
            std::array<uint8_t, 16> link_local{};
            uint64_t start_time{};
        };

        machine_network describe(windows_emulator& win_emu)
        {
            const auto& identity = win_emu.hardware();

            machine_network network{};
            network.loopback = identity.system_uuid;

            constexpr std::array<uint8_t, 8> setup_node{0xAA, 0xC8, 0x80, 0x6E, 0x6F, 0x6E, 0x69, 0x63};

            network.loopback[7] = 0x11;
            memcpy(network.loopback.data() + 8, setup_node.data(), setup_node.size());

            network.network = network.loopback;
            network.loopback[0] = static_cast<uint8_t>(network.loopback[0] | 1);
            network.network[0] = static_cast<uint8_t>(network.loopback[0] & ~1);

            network.interfaces[0] = network_interface{
                .luid = loopback_luid,
                .index = loopback_index,
                .type = type_loopback,
                .alias = u"Loopback Pseudo-Interface 1",
                .description = u"Software Loopback Interface 1",
                .guid = network.loopback,
                .access = 1,
                .medium = 17,
                .speed = loopback_speed,
            };

            network.interfaces[1] = network_interface{
                .luid = ethernet_luid,
                .index = ethernet_index,
                .type = type_ethernet,
                .alias = u"Ethernet",
                .description = u"Realtek PCIe GbE Family Controller",
                .guid = identity.network_interface,
                .address = identity.network_address,
                .access = 2,
                .flags = 0x21,
                .physical_medium = 14,
                .connector = true,
                .speed = ethernet_speed,
                .capabilities = 0x100,
            };

            network.address = identity.local_address;
            network.gateway = hardware_profile::gateway_address;

            // fe80::, and an interface identifier that the address of the adapter does not show.
            network.link_local[0] = 0xFE;
            network.link_local[1] = 0x80;

            memcpy(network.link_local.data() + 8, identity.disk_id.data(), 8);
            network.start_time = win_emu.boot_time() + 80000000;

            return network;
        }

        // --- the tables of NDIS
        // ---------------------------------------------------------------------------------------

        // The interface's row as Windows 10 had it: what can be set, what changes and what does not.
        row describe_interface(const machine_network& network, const network_interface& entry)
        {
            row result{.key = as_bytes(entry.luid), .rw = bytes(1092), .dynamic = bytes(216), .statics = bytes(600)};

            memcpy(result.rw.data(), network.network.data(), network.network.size());
            put<uint32_t>(result.rw, 0x10, 1); // administratively up
            put_string(result.rw, 0x14, entry.alias);
            put_address(result.rw, 0x218, entry.address);

            put<uint32_t>(result.dynamic, 0x00, 1); // operational
            put<uint32_t>(result.dynamic, 0x08, 1); // media connected
            put<uint32_t>(result.dynamic, 0x0C, 2);
            put<uint32_t>(result.dynamic, 0x10, mtu);
            put<uint32_t>(result.dynamic, 0x14, entry.capabilities);
            put<uint64_t>(result.dynamic, 0x18, entry.speed);
            put<uint64_t>(result.dynamic, 0x20, entry.speed);

            if (!entry.is_loopback())
            {
                // Some traffic since the machine came up: octets and packets received and sent.
                put<uint64_t>(result.dynamic, 0x50, 913407216);
                put<uint64_t>(result.dynamic, 0x58, 812345);
                put<uint64_t>(result.dynamic, 0x60, 9214);
                put<uint64_t>(result.dynamic, 0x68, 30581);
                put<uint64_t>(result.dynamic, 0x70, 97105331);
                put<uint64_t>(result.dynamic, 0x78, 421877);
                put<uint64_t>(result.dynamic, 0x80, 2203);
                put<uint64_t>(result.dynamic, 0x88, 318);
                put<uint64_t>(result.dynamic, 0xA0, 908120447);
                put<uint64_t>(result.dynamic, 0xA8, 1632104);
                put<uint64_t>(result.dynamic, 0xB0, 3654665);
                put<uint64_t>(result.dynamic, 0xB8, 96614912);
                put<uint64_t>(result.dynamic, 0xC0, 461003);
                put<uint64_t>(result.dynamic, 0xC8, 29416);
            }

            put<uint32_t>(result.dynamic, 0xD0, compartment_id);

            put<uint32_t>(result.statics, 0x000, entry.index);
            put_string(result.statics, 0x004, entry.description);

            put<uint32_t>(result.statics, 0x208, entry.type);
            put<uint32_t>(result.statics, 0x20C, entry.access);
            put<uint32_t>(result.statics, 0x214, 1); // a dedicated connection

            memcpy(result.statics.data() + 0x218, entry.guid.data(), entry.guid.size());
            put<uint16_t>(result.statics, 0x228, entry.connector ? 1 : 0);
            put_address(result.statics, 0x22A, entry.address);

            put<uint32_t>(result.statics, 0x24C, entry.flags);
            put<uint32_t>(result.statics, 0x250, entry.medium);
            put<uint32_t>(result.statics, 0x254, entry.physical_medium);

            return result;
        }

        // The same as Windows 11 has it: one structure for what changes, with the addresses in it.
        row describe_interface_v2(const machine_network& network, const network_interface& entry)
        {
            row result{.key = as_bytes(entry.luid), .dynamic = bytes(656), .statics = bytes(568)};

            put<uint32_t>(result.dynamic, 0x000, compartment_id);
            memcpy(result.dynamic.data() + 0x004, network.network.data(), network.network.size());
            put_string(result.dynamic, 0x014, entry.alias);
            put<uint32_t>(result.dynamic, 0x218, 1); // operational
            put<uint32_t>(result.dynamic, 0x220, mtu);
            put_address(result.dynamic, 0x224, entry.address);
            put_address(result.dynamic, 0x246, entry.address);

            put<uint32_t>(result.dynamic, 0x268, 1);
            put<uint64_t>(result.dynamic, 0x270, entry.speed);
            put<uint64_t>(result.dynamic, 0x278, entry.speed);
            put<uint32_t>(result.dynamic, 0x280, entry.capabilities);
            put<uint32_t>(result.dynamic, 0x284, 1); // media connected
            put<uint32_t>(result.dynamic, 0x288, 2);

            put<uint32_t>(result.statics, 0x000, entry.index);

            put_string(result.statics, 0x004, entry.description);

            put<uint32_t>(result.statics, 0x208, entry.type);
            put<uint32_t>(result.statics, 0x20C, entry.access);
            put<uint32_t>(result.statics, 0x214, 1);

            memcpy(result.statics.data() + 0x218, entry.guid.data(), entry.guid.size());

            put<uint32_t>(result.statics, 0x228, entry.connector ? 1 : 0);
            put<uint32_t>(result.statics, 0x22C, entry.flags);
            put<uint32_t>(result.statics, 0x230, entry.medium);
            put<uint32_t>(result.statics, 0x234, entry.physical_medium);

            return result;
        }

        // --- the tables of IPv4 and IPv6
        // ------------------------------------------------------------------------------

        row describe_ip_interface(const machine_network& network, const network_interface& entry, const bool v6)
        {
            const auto loopback = entry.is_loopback();
            row result{.key = as_bytes(entry.luid), .rw = bytes(240), .statics = bytes(32)};
            auto& rw = result.rw;

            // The second byte is set on an interface that DHCP configures. This one's address is set by hand, which
            // needs no DHCP client service to ask about it.
            put<uint32_t>(rw, 0x04, 0x00010000);
            put<uint32_t>(rw, 0x08, v6 ? 0 : 0x01010000);
            put<uint32_t>(rw, 0x10, loopback ? 0xFFFFFFFF : 0);

            // What differs between the two protocols, and between the loopback interface and an adapter.
            uint32_t discovery = 2;
            uint32_t address_checks = 0;
            uint32_t connectivity = 0xFFFFFFFF;

            if (v6)
            {
                discovery = loopback ? 1 : 0;
            }

            if (!loopback)
            {
                address_checks = v6 ? 1 : 3;
                connectivity = v6 ? 0 : 3;
            }

            put<uint32_t>(rw, 0x14, discovery);
            put<uint32_t>(rw, 0x1C, loopback ? 75 : 20); // the metric
            put<uint32_t>(rw, 0x20, 30000);              // how long a neighbour stays reachable
            put<uint32_t>(rw, 0x24, 1000);               // and how long until it is asked again
            put<uint32_t>(rw, 0x28, 600000);
            put<uint32_t>(rw, 0x2C, address_checks); // duplicate address detection transmits
            put<uint32_t>(rw, 0x30, v6 ? 2 : 1);
            put<uint32_t>(rw, 0x34, v6 ? 0 : 0x1964);

            // The zones of the narrow scopes are the interface's own; the wider ones are the one zone there is.
            for (size_t offset = 0x38; offset < 0x48; offset += 4)
            {
                put<uint32_t>(rw, offset, entry.index);
            }

            for (size_t offset = 0x48; offset < 0x70; offset += 4)
            {
                put<uint32_t>(rw, offset, 1);
            }

            put<uint32_t>(rw, 0x74, 1);
            put<uint32_t>(rw, 0x78, loopback ? 0xFFFFFFFF : mtu);
            put<uint32_t>(rw, 0x7C, 0x40);

            if (v6 && !loopback)
            {
                put<uint32_t>(rw, 0x84, 0x40);
                memcpy(rw.data() + 0x88, network.link_local.data(), network.link_local.size());
            }

            put<uint32_t>(rw, 0x9C, 1800);
            put<uint32_t>(rw, 0xA0, 1);
            put<uint32_t>(rw, 0xB8, 3);

            if (!loopback)
            {
                put<uint32_t>(rw, 0xB0, 10000000);

                // The network the interface found itself on.
                memcpy(rw.data() + 0xC0, network.network.data(), network.network.size());
                rw[0xC0] = static_cast<uint8_t>(rw[0xC0] ^ 0x5A);
            }

            put<uint32_t>(rw, 0xD0, connectivity);
            put<uint32_t>(rw, 0xD8, 1000);
            put<uint32_t>(rw, 0xE0, 1);
            put<uint32_t>(rw, 0xE4, v6 ? 0x01010000 : 0);
            put<uint32_t>(rw, 0xE8, 1);

            put<uint32_t>(result.statics, 0x00, loopback ? 0x00010000 : 0x00010101);
            put<uint32_t>(result.statics, 0x04, entry.type);

            if (!loopback)
            {
                put<uint64_t>(result.statics, 0x10, entry.luid);
            }

            return result;
        }

        struct unicast_address
        {
            uint64_t luid{};
            std::span<const uint8_t> address{};
            uint32_t lifetime{0xFFFFFFFF};
            uint32_t prefix_origin{2};
            uint32_t suffix_origin{2};
            uint32_t prefix_length{};
            uint32_t scope{};
        };

        row describe_unicast(const machine_network& network, const unicast_address& entry)
        {
            row result{
                .key = as_bytes(entry.luid),
                .rw = bytes(28),
                .dynamic = bytes(8),
                .statics = as_bytes(network.start_time),
            };

            result.key.insert(result.key.end(), entry.address.begin(), entry.address.end());
            result.key.resize(entry.address.size() == 4 ? 16 : 24);

            put<uint32_t>(result.rw, 0x00, entry.lifetime);
            put<uint32_t>(result.rw, 0x04, entry.lifetime);
            put<uint32_t>(result.rw, 0x08, entry.prefix_origin);
            put<uint32_t>(result.rw, 0x0C, entry.suffix_origin);
            put<uint32_t>(result.rw, 0x10, entry.prefix_length);
            put<uint32_t>(result.dynamic, 0x00, entry.scope);
            put<uint32_t>(result.dynamic, 0x04, 4); // the address is preferred

            return result;
        }

        // A route of IPv4: the prefix, the interface it leaves by and the next hop, if it has one.
        row describe_route(
            const std::array<uint8_t, 4> prefix,
            const uint8_t length,
            const uint64_t luid,
            const std::array<uint8_t, 4> next_hop = {}
        )
        {
            row result{.key = bytes(48)};
            put<uint32_t>(result.key, 0x00, 1);
            memcpy(result.key.data() + 0x04, prefix.data(), prefix.size());
            result.key[0x08] = length;

            put<uint32_t>(result.key, 0x14, 0x01000000);
            put<uint64_t>(result.key, 0x18, luid);
            put<uint64_t>(result.key, 0x20, luid);

            memcpy(result.key.data() + 0x28, next_hop.data(), next_hop.size());

            return result;
        }

        table build_routes(const machine_network& network)
        {
            const auto& address = network.address;
            const std::array<uint8_t, 4> subnet{address[0], address[1], address[2], 0};
            const std::array<uint8_t, 4> broadcast{address[0], address[1], address[2], 255};

            return {
                describe_route({0, 0, 0, 0}, 0, ethernet_luid, network.gateway),
                describe_route({127, 0, 0, 0}, 8, loopback_luid),
                describe_route({127, 0, 0, 1}, 32, loopback_luid),
                describe_route({127, 255, 255, 255}, 32, loopback_luid),
                describe_route(subnet, 24, ethernet_luid),
                describe_route(address, 32, ethernet_luid),
                describe_route(broadcast, 32, ethernet_luid),
                describe_route({224, 0, 0, 0}, 4, loopback_luid),
                describe_route({224, 0, 0, 0}, 4, ethernet_luid),
                describe_route({255, 255, 255, 255}, 32, loopback_luid),
                describe_route({255, 255, 255, 255}, 32, ethernet_luid),
            };
        }

        table build_unicast(const machine_network& network, const bool v6)
        {
            if (v6)
            {
                constexpr std::array<uint8_t, 16> loopback{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

                return {
                    describe_unicast(network, {.luid = loopback_luid, .address = loopback, .prefix_length = 128}),
                    describe_unicast(
                        network,
                        {
                            .luid = ethernet_luid,
                            .address = network.link_local,
                            .suffix_origin = 4,
                            .prefix_length = 64,
                            .scope = ethernet_index,
                        }
                    ),
                };
            }

            constexpr std::array<uint8_t, 4> loopback{127, 0, 0, 1};

            return {
                describe_unicast(network, {.luid = loopback_luid, .address = loopback, .prefix_length = 8}),
                // Set by hand, as the interface's settings in the registry say.
                describe_unicast(
                    network,
                    {
                        .luid = ethernet_luid,
                        .address = network.address,
                        .prefix_origin = 1,
                        .suffix_origin = 1,
                        .prefix_length = 24,
                    }
                ),
            };
        }

        // The settings of the IPv4 stack that are the same on every machine, as Windows 11 has them.
        row describe_ip_globals(const size_t interface_count)
        {
            constexpr std::array<uint8_t, 156> settings{
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
                0x00, 0x10, 0x00, 0x00, 0xE0, 0xAA, 0x74, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x2C, 0x01, 0x00, 0x00, 0x2C, 0x01, 0x00, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
                0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x02, 0x00, 0x00, 0x01, 0x01, 0x0A, 0x00,
                0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00, 0xFE, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
            };

            row result{
                .rw = bytes(settings.begin(), settings.end()),
                .dynamic = bytes(208),
                .statics = as_bytes(uint32_t{60}),
            };

            put<uint32_t>(result.dynamic, 0x00, 1);
            put<uint32_t>(result.dynamic, 0x04, 5);
            put<uint32_t>(result.dynamic, 0x08, 5);
            put<uint32_t>(result.dynamic, 0x0C, static_cast<uint32_t>(interface_count));

            // Datagrams received, delivered and sent since the machine came up.
            put<uint64_t>(result.dynamic, 0x10, 843912);
            put<uint64_t>(result.dynamic, 0x28, 843107);
            put<uint64_t>(result.dynamic, 0x30, 424316);
            put<uint64_t>(result.dynamic, 0x40, 426780);
            put<uint32_t>(result.dynamic, 0x94, 2);
            put<uint32_t>(result.dynamic, 0x98, 1);

            return result;
        }

        std::optional<table> build_table(const machine_network& network, const module_id& module, const uint64_t id)
        {
            const auto each_interface = [&](const auto& describe_one) {
                table result{};

                for (const auto& entry : network.interfaces)
                {
                    result.push_back(describe_one(entry));
                }

                return result;
            };

            if (module == ndis_module)
            {
                switch (id)
                {
                case ndis_interface_table:
                    return each_interface([&](const network_interface& entry) {
                        return describe_interface(network, entry);
                    });

                case ndis_interface_table_v2:
                    return each_interface([&](const network_interface& entry) {
                        return describe_interface_v2(network, entry);
                    });

                case ndis_index_table:
                    return each_interface([&](const network_interface& entry) {
                        return row{.key = as_bytes(entry.index), .statics = as_bytes(entry.luid)}; //
                    });

                case ndis_guid_table:
                    // The compartment an identifier names, by its number.
                    return table{
                        row{
                            .key = bytes(network.network.begin(), network.network.end()),
                            .statics = as_bytes(compartment_id),
                        },
                    };

                case ndis_compartment_table: {
                    // The compartment, by its number: what it has set, with the identifier of its network in it.
                    row entry{.key = as_bytes(compartment_id), .rw = bytes(0x664)};
                    memcpy(entry.rw.data() + 0x654, network.network.data(), network.network.size());

                    return table{std::move(entry)};
                }

                case ndis_global_table:
                    // The compartment of the caller, and nothing that would make it see the others' interfaces.
                    return table{row{.rw = as_bytes(uint64_t{compartment_id})}};

                default:
                    return table{};
                }
            }

            if (module != ipv4_module && module != ipv6_module)
            {
                return std::nullopt;
            }

            const auto v6 = module == ipv6_module;

            switch (id)
            {
            case ip_interface_table:
                return each_interface([&](const network_interface& entry) {
                    return describe_ip_interface(network, entry, v6);
                });

            case ip_unicast_table:
                return build_unicast(network, v6);

            case ip_forward_table:
                return v6 ? table{} : build_routes(network);

            case ip_compartment_table: {
                // The compartment's settings - forwarding is off and datagrams live for 128 hops - and how many
                // interfaces, addresses and routes it has.
                row compartment{.key = as_bytes(compartment_id), .rw = bytes(16), .dynamic = bytes(16)};
                put<uint32_t>(compartment.rw, 0x00, 1);
                put<uint32_t>(compartment.rw, 0x08, 128);
                put<uint32_t>(compartment.dynamic, 0x00, static_cast<uint32_t>(network.interfaces.size()));
                put<uint32_t>(compartment.dynamic, 0x04, static_cast<uint32_t>(build_unicast(network, v6).size()));
                put<uint32_t>(compartment.dynamic, 0x0C, static_cast<uint32_t>(build_routes(network).size()));

                return table{std::move(compartment)};
            }

            case ip_global_table:
                return table{describe_ip_globals(network.interfaces.size())};

            default:
                return table{};
            }
        }

        // The interface a datagram to an address leaves by: the loopback interface for the machine's own addresses,
        // the adapter for everything else, which is on the local network or behind the router.
        std::optional<row> find_best_route(const machine_network& network, const std::span<const uint8_t> key)
        {
            if (key.size() < 8)
            {
                return std::nullopt;
            }

            const auto local = key[4] == 127
                || std::equal(network.address.begin(), network.address.end(), key.begin() + 4);

            row result{.key = bytes(key.begin(), key.end()), .dynamic = bytes(0x60)};
            put<uint32_t>(result.dynamic, 0x58, local ? loopback_index : ethernet_index);

            return result;
        }

        // --- the requests
        // ---------------------------------------------------------------------------------------------

        constexpr uint32_t get_parameter = 0x120007;
        constexpr uint32_t get_all_parameters = 0x12000F;
        constexpr uint32_t enumerate_all = 0x12001B;

        struct buffer_descriptor
        {
            uint64_t address{};
            uint32_t size{};
            uint32_t padding{};
        };

        struct request_header
        {
            std::array<uint64_t, 2> reserved{};
            uint64_t module{};
            uint64_t table{};
            uint32_t first_argument{};
            uint32_t second_argument{};
            std::array<buffer_descriptor, 4> buffers{};
        };

        struct parameter_request
        {
            std::array<uint64_t, 2> reserved{};
            uint64_t module{};
            uint64_t table{};
            uint32_t first_argument{};
            uint32_t second_argument{};
            buffer_descriptor key{};
            uint64_t type{};
            uint64_t output{};
            uint32_t size{};
            uint32_t offset{};
        };

        static_assert(sizeof(request_header) == 0x68);
        static_assert(sizeof(parameter_request) == 0x50);

        // The row a key names. A table that has one row and no key is asked without one.
        const row* find_row(windows_emulator& win_emu, const table& rows, const buffer_descriptor& key)
        {
            bytes value(std::min<uint32_t>(key.size, 256));

            if (!value.empty() && !win_emu.emu().try_read_memory(key.address, value.data(), value.size()))
            {
                return nullptr;
            }

            for (const auto& entry : rows)
            {
                if (entry.key.size() == value.size() && entry.key == value)
                {
                    return &entry;
                }
            }

            return nullptr;
        }

        // A column of some rows, in the caller's array of elements of the size it asked for.
        bool write_column(
            windows_emulator& win_emu,
            const table& rows,
            const size_t count,
            const size_t column,
            const buffer_descriptor& target
        )
        {
            if (!target.address || !target.size)
            {
                return true;
            }

            bytes data(count * target.size);

            for (size_t i = 0; i < count; ++i)
            {
                const auto& source = rows[i].column(column);
                memcpy(data.data() + i * target.size, source.data(), std::min<size_t>(source.size(), target.size));
            }

            return data.empty() || win_emu.emu().try_write_memory(target.address, data.data(), data.size());
        }

        void set_information(const io_device_context& context, const uint64_t information)
        {
            if (context.io_status_block)
            {
                IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                block.Information = information;
                context.io_status_block.write(block);
            }
        }
    }

    std::optional<NTSTATUS> handle_request(windows_emulator& win_emu, const io_device_context& context)
    {
        if (!win_emu.has_hardware_profile() || win_emu.process.is_wow64_process)
        {
            return std::nullopt;
        }

        const auto code = context.io_control_code;
        auto expected = sizeof(request_header) + 8;

        if (code == get_parameter)
        {
            expected = sizeof(parameter_request);
        }
        else if (code == get_all_parameters)
        {
            expected = sizeof(request_header);
        }

        if ((code != get_parameter && code != get_all_parameters && code != enumerate_all)
            || context.input_buffer_length < expected)
        {
            return std::nullopt;
        }

        // The three requests begin alike.
        request_header header{};
        module_id module{};

        if (!win_emu.emu().try_read_memory(
                context.input_buffer, &header, offsetof(request_header, buffers) + sizeof(buffer_descriptor)
            )
            || !win_emu.emu().try_read_memory(header.module, module.data(), module.size()))
        {
            return STATUS_ACCESS_VIOLATION;
        }

        const auto rows = build_table(describe(win_emu), module, header.table);

        if (!rows)
        {
            return std::nullopt;
        }

        if (code == get_parameter)
        {
            const auto request = win_emu.emu().read_memory<parameter_request>(context.input_buffer);
            const auto* entry = find_row(win_emu, *rows, request.key);

            std::optional<row> route{};

            if (!entry && module == ipv4_module && header.table == ip_best_route_table)
            {
                bytes key(std::min<uint32_t>(request.key.size, 64));

                if (!key.empty() && win_emu.emu().try_read_memory(request.key.address, key.data(), key.size()))
                {
                    route = find_best_route(describe(win_emu), key);
                    entry = route ? &*route : nullptr;
                }
            }

            if (!entry || request.type > 2)
            {
                return status_not_found;
            }

            const auto& column = entry->column(static_cast<size_t>(request.type) + 1);

            if (request.offset > column.size() || request.size > column.size() - request.offset)
            {
                return STATUS_INVALID_PARAMETER;
            }

            if (request.size
                && !win_emu.emu().try_write_memory(request.output, column.data() + request.offset, request.size))
            {
                return STATUS_ACCESS_VIOLATION;
            }

            set_information(context, sizeof(parameter_request));

            return STATUS_SUCCESS;
        }

        if (!win_emu.emu().try_read_memory(context.input_buffer, &header, sizeof(header)))
        {
            return STATUS_ACCESS_VIOLATION;
        }

        if (code == get_all_parameters)
        {
            const auto* entry = find_row(win_emu, *rows, header.buffers[0]);

            if (!entry)
            {
                return status_not_found;
            }

            const table single{*entry};

            for (size_t column = 1; column < header.buffers.size(); ++column)
            {
                if (!write_column(win_emu, single, 1, column, header.buffers[column]))
                {
                    return STATUS_ACCESS_VIOLATION;
                }
            }

            set_information(context, sizeof(request_header));

            return STATUS_SUCCESS;
        }

        // The caller says how many rows it has room for and learns how many there are.
        const auto capacity = win_emu.emu().read_memory<uint64_t>(context.input_buffer + sizeof(request_header));
        const auto count = static_cast<size_t>(std::min<uint64_t>(capacity, rows->size()));

        for (size_t column = 0; column < header.buffers.size(); ++column)
        {
            if (!write_column(win_emu, *rows, count, column, header.buffers[column]))
            {
                return STATUS_ACCESS_VIOLATION;
            }
        }

        win_emu.emu().write_memory<uint64_t>(context.input_buffer + sizeof(request_header), rows->size());
        set_information(context, sizeof(request_header) + 8);

        return capacity != 0 && capacity < rows->size() ? STATUS_BUFFER_OVERFLOW : STATUS_SUCCESS;
    }
}
