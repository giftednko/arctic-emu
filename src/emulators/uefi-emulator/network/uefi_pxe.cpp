#include "../uefi_internal.hpp"
#include "uefi_network_card.hpp"
#include "uefi_packets.hpp"
#include "uefi_pxe_layout.hpp"
#include "../tables/uefi_smbios_layout.hpp"

#include <algorithm>
#include <charconv>
#include <ranges>

// EFI_PXE_BASE_CODE_PROTOCOL (UEFI 2.10, 24.3) above the firmware's own side of the network, and EFI_LOAD_FILE_PROTOCOL
// by which a machine starts from there: an address by DHCP, and the file it names by TFTP (RFC 1350, with the options
// of RFC 2347 to 2349).

namespace sogen
{
    namespace
    {
        namespace pxe = uefi::pxe;
        namespace snp = uefi::simple_network;
        using uefi::ip_stack;
        using namespace uefi::packets;

        constexpr uint64_t second = 1'000'000'000;

        constexpr uint16_t file_port = 69;
        constexpr uint16_t read_request = 1;
        constexpr uint16_t data_block = 3;
        constexpr uint16_t confirmation = 4;
        constexpr uint16_t failure = 5;
        constexpr uint16_t options_taken = 6;
        constexpr uint16_t no_room = 3;
        constexpr size_t block_header = 4;
        constexpr uint32_t plain_block_size = 512;
        constexpr uint32_t smallest_block_size = 8;
        constexpr uint32_t largest_block_size = pxe::largest_datagram - block_header;
        constexpr uint64_t file_patience = 2 * second;
        constexpr uint32_t most_file_tries = 5;
        constexpr size_t longest_name = 0x200;
        constexpr uint64_t datagram_patience = 3 * second;

        // The fields and the options of a DHCP message.
        constexpr size_t next_server_field = 20;
        constexpr size_t file_field = 108;
        constexpr size_t file_field_size = 128;
        constexpr uint8_t option_server = 54;
        constexpr uint8_t option_file_server = 66;
        constexpr uint8_t option_file = 67;

        pxe::address address_of(const uint32_t value)
        {
            return {
                static_cast<uint8_t>(value >> 24),
                static_cast<uint8_t>(value >> 16),
                static_cast<uint8_t>(value >> 8),
                static_cast<uint8_t>(value),
            };
        }

        bool is_for_one(const uint32_t address)
        {
            return address != 0 && address < 0xE0000000;
        }

        bool is_mask(const uint32_t mask)
        {
            return (~mask & (~mask + 1)) == 0;
        }

        pxe::packet packet_of(const std::span<const uint8_t> data)
        {
            pxe::packet packet{};
            std::copy_n(data.begin(), std::min(data.size(), packet.size()), packet.begin());

            return packet;
        }

        // What a machine that starts from the network says of itself: the longest answer it takes, that it is a PC with
        // 64 bits and UEFI (RFC 4578), and its number.
        std::vector<uint8_t> client_options()
        {
            constexpr std::string_view name{"PXEClient:Arch:00007:UNDI:003016"};
            std::vector<uint8_t> options{57, 2, pxe::largest_datagram >> 8, pxe::largest_datagram & 0xFF};

            options.push_back(60);
            options.push_back(static_cast<uint8_t>(name.size()));

            add(options, name);
            add(options, std::array<uint8_t, 9>{93, 2, 0, 7, 94, 3, 1, 3, 16});
            add(options, std::array<uint8_t, 3>{97, 17, 0});
            add(options, uefi::smbios::machine_identifier);

            return options;
        }

        std::string text_of(const std::span<const uint8_t> data)
        {
            return {data.begin(), std::ranges::find(data, uint8_t{0})};
        }

        std::optional<uint32_t> address_in(const std::string_view text)
        {
            uint32_t address{};
            const auto* at = text.data();
            const auto* const end = at + text.size();

            for (size_t i = 0; i < sizeof(address); ++i)
            {
                uint8_t part{};
                const auto dot = i != 0 ? 1 : 0;

                if (end - at <= dot || (dot != 0 && *at != '.'))
                {
                    return std::nullopt;
                }

                const auto [behind, error] = std::from_chars(at + dot, end, part);

                if (error != std::errc{})
                {
                    return std::nullopt;
                }

                at = behind;
                address = address << 8 | part;
            }

            return at == end ? std::optional{address} : std::nullopt;
        }

        struct boot_file
        {
            uint32_t server{};
            std::string name{};
        };

        boot_file boot_file_of(const std::span<const uint8_t> message)
        {
            const auto named = ip_stack::option_of(message, option_file);
            const auto server = ip_stack::option_of(message, option_server);
            boot_file file{.server = get32(message, next_server_field), .name = text_of(named)};

            if (file.name.empty())
            {
                file.name = text_of(message.subspan(file_field, file_field_size));
            }

            if (file.server == 0)
            {
                const auto own = server.size() == 4 ? get32(server, 0) : 0;
                file.server = address_in(text_of(ip_stack::option_of(message, option_file_server))).value_or(own);
            }

            return file;
        }
    }

    struct uefi_emulator::impl::file_transfer
    {
        file_request wanted{};
        uint16_t port{};
        uint16_t server_port{file_port};
        uint16_t next_block{1};
        uint32_t block_size{plain_block_size};
        uint64_t size{};
        std::vector<uint8_t> last_message{};
        std::optional<uefi::status> over{};
    };

    // What UdpRead is told to look for, and where what it finds goes.
    struct uefi_emulator::impl::datagram_wish
    {
        uint16_t flags{};
        uint64_t to{};
        uint64_t to_port{};
        uint64_t from{};
        uint64_t from_port{};
        uint64_t header_size{};
        uint64_t header{};
        uint64_t size{};
        uint64_t buffer{};
    };

    // --[ What the protocol tells of itself
    // ]---------------------------------------------------------------------------

    template <typename T>
    void uefi_emulator::impl::set_base_code_mode(const uint64_t field, const T& value)
    {
        this->write(this->base_code.mode + field, value);
    }

    uefi::status uefi_emulator::impl::start_base_code(const bool ipv6)
    {
        if (this->read<uint8_t>(this->base_code.mode) != 0)
        {
            return uefi::already_started;
        }

        if (ipv6)
        {
            return uefi::unsupported;
        }

        if (const auto status = this->open_own_network(); status != uefi::success)
        {
            return status;
        }

        const auto has_callback =
            this->find_protocol(this->base_code.handle, uefi::guids::pxe_base_code_callback).has_value();

        this->write(
            this->base_code.mode,
            pxe::mode_data{
                .started = 1,
                .auto_arp = 1,
                .make_callbacks = has_callback ? uint8_t{1} : uint8_t{0},
                .time_to_live = pxe::default_time_to_live,
            }
        );

        return uefi::success;
    }

    void uefi_emulator::impl::stop_base_code()
    {
        this->close_own_network();
        this->set_base_code_mode(offsetof(pxe::mode_data, started), uint8_t{0});
    }

    void uefi_emulator::impl::note_neighbours()
    {
        std::array<pxe::neighbour, pxe::most_neighbours> known{};
        uint32_t count{};

        for (const auto& [address, card] : this->network_stack.neighbours() | std::views::take(known.size()))
        {
            known[count].ip = address_of(address);
            std::ranges::copy(card, known[count].card.begin());
            ++count;
        }

        this->set_base_code_mode(offsetof(pxe::mode_data, neighbours), known);
        this->set_base_code_mode(offsetof(pxe::mode_data, neighbour_count), count);
    }

    void uefi_emulator::impl::note_icmp_error(const std::span<const uint8_t> message)
    {
        pxe::icmp_error error{};
        std::memcpy(&error, message.data(), std::min(message.size(), offsetof(pxe::icmp_error, padding)));
        this->set_base_code_mode(offsetof(pxe::mode_data, icmp), error);
        this->set_base_code_mode(offsetof(pxe::mode_data, icmp_error_received), uint8_t{1});
    }

    void uefi_emulator::impl::filter_station_only()
    {
        this->set_base_code_mode(offsetof(pxe::mode_data, filter), pxe::ip_filter{.filters = pxe::takes_station});
        this->network_stack.also_take({});
    }

    guest_task<bool> uefi_emulator::impl::show_packet(
        const uint64_t function,
        const bool received,
        const std::vector<uint8_t> packet
    )
    {
        const auto callback = this->find_protocol(this->base_code.handle, uefi::guids::pxe_base_code_callback);

        if (!callback || this->read<uint8_t>(this->base_code.mode + offsetof(pxe::mode_data, make_callbacks)) == 0)
        {
            co_return true;
        }

        this->write(this->base_code.shown_packet, packet_of(packet));

        const std::vector<uint64_t> arguments{
            *callback,
            function,
            received ? uint64_t{1} : uint64_t{0},
            packet.size(),
            this->base_code.shown_packet,
        };

        const auto answer = co_await guest_call{
            *this,
            this->read<uint64_t>(*callback + pxe::callback_function),
            arguments,
        };

        co_return static_cast<uint32_t>(answer) == pxe::goes_on;
    }

    // --[ An address
    // ]--------------------------------------------------------------------------------------------------

    guest_task<uefi::status> uefi_emulator::impl::get_station_address()
    {
        constexpr uint64_t longest = 60 * second;

        this->network_stack.ask_for_address(client_options(), this->machine_time());

        const auto& lease = this->network_stack.address_lease();
        const auto end = this->machine_time() + longest;

        const auto is_over = [&lease] {
            return lease.how != ip_stack::progress::under_way;
        };

        if (!co_await this->show_packet(pxe::on_dhcp, false, lease.question))
        {
            co_return uefi::aborted;
        }

        this->set_base_code_mode(offsetof(pxe::mode_data, packets), packet_of(lease.question));
        this->set_base_code_mode(offsetof(pxe::mode_data, discover_valid), uint8_t{1});

        co_await this->wait_on_network([&] { return is_over() || !lease.offer.empty(); }, end);

        if (lease.offer.empty())
        {
            co_return uefi::no_response;
        }

        if (!co_await this->show_packet(pxe::on_dhcp, true, lease.offer))
        {
            co_return uefi::aborted;
        }

        co_await this->wait_on_network(is_over, end);

        if (lease.how != ip_stack::progress::done)
        {
            co_return lease.how == ip_stack::progress::refused ? uefi::no_response : uefi::timeout;
        }

        if (!co_await this->show_packet(pxe::on_dhcp, true, lease.confirmation))
        {
            co_return uefi::aborted;
        }

        const auto& own = this->network_stack.configuration();

        this->set_base_code_mode(
            offsetof(pxe::mode_data, packets) + sizeof(pxe::packet), packet_of(lease.confirmation)
        );

        this->set_base_code_mode(offsetof(pxe::mode_data, ack_received), uint8_t{1});
        this->set_base_code_mode(offsetof(pxe::mode_data, station), address_of(own.address));
        this->set_base_code_mode(offsetof(pxe::mode_data, mask), address_of(own.mask));
        this->set_base_code_mode(offsetof(pxe::mode_data, routes), pxe::route{.gateway = address_of(own.router)});
        this->set_base_code_mode(offsetof(pxe::mode_data, route_count), uint32_t{own.router != 0 ? 1U : 0U});

        this->filter_station_only();
        this->note_neighbours();

        co_return uefi::success;
    }

    // --[ Files
    // ]-------------------------------------------------------------------------------------------------------

    guest_task<uefi_emulator::impl::file_answer> uefi_emulator::impl::get_file(const file_request wanted)
    {
        const auto port = this->network_stack.open_port(0);
        const auto closes = utils::finally([&] { this->network_stack.close_port(*port); });
        file_transfer transfer{.wanted = wanted, .port = *port};

        const auto send = [&](std::vector<uint8_t> message) {
            this->network_stack.send_datagram(
                {
                    .from = this->network_stack.configuration().address,
                    .to = wanted.server,
                    .from_port = transfer.port,
                    .to_port = transfer.server_port,
                    .data = std::move(message),
                },
                this->machine_time()
            );
        };

        auto& request = transfer.last_message;
        add16(request, read_request);

        for (const auto& text : {
                 wanted.name,
                 std::string{"octet"},
                 std::string{"tsize"},
                 std::string{"0"},
                 std::string{"blksize"},
                 std::to_string(wanted.block_size),
             })
        {
            add(request, std::string_view{text});
            request.push_back(0);
        }

        send(request);

        for (uint32_t tries = 1; !transfer.over;)
        {
            const auto& arrived = *this->network_stack.find_port(transfer.port);

            const auto has_news = [&arrived] {
                return !arrived.came.empty() || !arrived.refusal.empty();
            };

            if (!co_await this->wait_on_network(has_news, this->machine_time() + file_patience))
            {
                if (++tries > most_file_tries)
                {
                    transfer.over = uefi::timeout;
                    break;
                }

                send(transfer.last_message);

                continue;
            }

            if (!arrived.refusal.empty())
            {
                this->note_icmp_error(arrived.refusal);
                transfer.over = uefi::icmp_error;
                break;
            }

            const auto message = std::move(this->network_stack.find_port(transfer.port)->came.front());

            this->network_stack.find_port(transfer.port)->came.pop_front();

            const auto is_first = transfer.server_port == file_port;

            if (message.from != wanted.server || (!is_first && message.from_port != transfer.server_port)
                || message.data.size() < block_header)
            {
                continue;
            }

            transfer.server_port = message.from_port;

            if (!co_await this->show_packet(pxe::on_tftp, true, message.data))
            {
                transfer.over = uefi::aborted;
                transfer.last_message = {0, failure, 0, 0, 0};
            }
            else
            {
                this->take_file_message(transfer, message.data);
            }

            tries = 1;

            if (!transfer.last_message.empty())
            {
                send(transfer.last_message);
            }
        }

        this->service_own_network();

        co_return file_answer{.status = *transfer.over, .size = transfer.size};
    }

    // Leaves what is to be answered in last_message, or nothing.
    void uefi_emulator::impl::take_file_message(file_transfer& under_way, const std::span<const uint8_t> message)
    {
        auto& answer = under_way.last_message;
        const auto& wanted = under_way.wanted;

        const auto end_early = [&](const uefi::status status) {
            under_way.over = status;
            answer.clear();
            add16(answer, failure);
            add16(answer, status == uefi::buffer_too_small ? no_room : uint16_t{0});
            answer.push_back(0);
        };

        const auto confirm = [&](const uint16_t block) {
            answer.clear();
            add16(answer, confirmation);
            add16(answer, block);
        };

        const auto kind = get16(message, 0);

        if (kind == failure)
        {
            pxe::tftp_error error{.code = message[3]};
            const auto text = text_of(message.subspan(block_header));

            std::copy_n(text.begin(), std::min(text.size(), error.text.size() - 1), error.text.begin());
            this->set_base_code_mode(offsetof(pxe::mode_data, tftp), error);
            this->set_base_code_mode(offsetof(pxe::mode_data, tftp_error_received), uint8_t{1});
            under_way.over = uefi::tftp_error;
            answer.clear();
        }
        else if (kind == options_taken && under_way.next_block == 1)
        {
            std::optional<uint64_t> told{};

            for (auto rest = message.subspan(2); !rest.empty();)
            {
                const auto name = text_of(rest);
                rest = rest.subspan(std::min(name.size() + 1, rest.size()));

                const auto text = text_of(rest);
                rest = rest.subspan(std::min(text.size() + 1, rest.size()));

                uint64_t value{};

                if (std::from_chars(text.data(), text.data() + text.size(), value).ec != std::errc{})
                {
                    continue;
                }

                if (name == "tsize")
                {
                    told = value;
                }
                else if (name == "blksize")
                {
                    under_way.block_size = static_cast<uint32_t>(std::min<uint64_t>(value, wanted.block_size));
                }
            }

            const auto has_no_room = told && wanted.buffer != 0 && *told > wanted.room;
            under_way.size = (told && wanted.asks_size) || has_no_room ? *told : 0;

            if (told && wanted.asks_size)
            {
                end_early(uefi::success);
            }
            else if (has_no_room)
            {
                end_early(uefi::buffer_too_small);
            }
            else
            {
                confirm(0);
            }
        }
        else if (kind == data_block && get16(message, 2) == under_way.next_block)
        {
            const auto data = message.subspan(block_header);

            if (wanted.buffer != 0 && under_way.size + data.size() <= wanted.room)
            {
                this->write_memory(wanted.buffer + under_way.size, data.data(), data.size());
            }

            under_way.size += data.size();
            confirm(under_way.next_block++);

            if (data.size() < under_way.block_size)
            {
                under_way.over = wanted.buffer != 0 && under_way.size > wanted.room ? uefi::buffer_too_small
                                                                                    : uefi::success;
            }
        }
        else if (kind != data_block)
        {
            answer.clear();
        }
    }

    guest_task<uefi::status> uefi_emulator::impl::transfer_file(const file_request wanted, const uint64_t size_place)
    {
        const auto answer = co_await this->get_file(wanted);

        if (answer.status == uefi::success || answer.status == uefi::buffer_too_small)
        {
            this->write<uint64_t>(size_place, answer.size);
        }

        this->filter_station_only();
        this->note_neighbours();

        co_return answer.status;
    }

    guest_task<uefi::status> uefi_emulator::impl::load_from_network(const uint64_t size_place, const uint64_t buffer)
    {
        const auto fails = [this](const uefi::status status) {
            this->stop_base_code();
            return status;
        };

        const auto start = this->start_base_code(false);

        if (start != uefi::success && start != uefi::already_started)
        {
            co_return start;
        }

        if (this->read<uint8_t>(this->base_code.mode + offsetof(pxe::mode_data, ack_received)) == 0)
        {
            if (const auto status = co_await this->get_station_address(); status != uefi::success)
            {
                co_return fails(status);
            }
        }

        const auto told = this->read<pxe::packet>(
            this->base_code.mode + offsetof(pxe::mode_data, packets) + sizeof(pxe::packet)
        );

        const auto file = boot_file_of(told);

        if (file.name.empty() || !is_for_one(file.server))
        {
            co_return fails(uefi::not_found);
        }

        file_request wanted{
            .server = file.server,
            .name = file.name,
            .block_size = largest_block_size,
            .asks_size = true,
        };

        const auto asked = co_await this->get_file(wanted);

        if (asked.status != uefi::success)
        {
            co_return fails(asked.status);
        }

        const auto room = this->read<uint64_t>(size_place);

        if (buffer == 0 || room < asked.size)
        {
            this->write<uint64_t>(size_place, asked.size);
            co_return uefi::buffer_too_small;
        }

        wanted.asks_size = false;
        wanted.buffer = buffer;
        wanted.room = room;

        const auto status = co_await this->transfer_file(wanted, size_place);

        co_return status == uefi::success ? status : fails(status);
    }

    // --[ Datagrams
    // ]---------------------------------------------------------------------------------------------------

    guest_task<uefi::status> uefi_emulator::impl::write_datagram(const ip_stack::datagram message)
    {
        constexpr uint64_t longest = 6 * second;

        if (!co_await this->show_packet(pxe::on_udp_write, false, message.data))
        {
            co_return uefi::aborted;
        }

        this->network_stack.send_datagram(message, this->machine_time());

        const auto neighbour = this->network_stack.next_hop(message.to);

        const auto has_left = [&] {
            return this->frames_to_send.empty() && !this->network_stack.waits_for(neighbour);
        };

        const auto left = co_await this->wait_on_network(has_left, this->machine_time() + longest);

        this->note_neighbours();

        co_return left && !this->network_stack.gave_up(neighbour) ? uefi::success : uefi::timeout;
    }

    guest_task<uefi::status> uefi_emulator::impl::read_datagram(const datagram_wish wanted)
    {
        const auto has = [&wanted](const uint16_t flag) {
            return (wanted.flags & flag) != 0;
        };

        const auto address_at = [this](const uint64_t place) {
            const auto value = place != 0 ? this->read<std::array<uint8_t, 4>>(place) : std::array<uint8_t, 4>{};
            return get32(value, 0);
        };

        const auto own = this->network_stack.configuration();
        const auto port = has(pxe::any_destination_port) ? ip_stack::every_port : this->read<uint16_t>(wanted.to_port);
        const auto to = wanted.to != 0 ? address_at(wanted.to) : own.address;
        const auto from = address_at(wanted.from);
        const auto from_port = has(pxe::any_source_port) ? uint16_t{0} : this->read<uint16_t>(wanted.from_port);
        const auto filter = this->read<pxe::ip_filter>(this->base_code.mode + offsetof(pxe::mode_data, filter));

        const auto passes_filter = [&](const uint32_t address) {
            const auto takes = [&filter](const uint8_t what) {
                return (filter.filters & what) != 0;
            };

            const auto is_group = (address >> 28) == 0xE;
            const auto is_for_all = address == 0xFFFFFFFF || (own.mask != 0 && address == (own.address | ~own.mask));

            return takes(pxe::takes_all) || (takes(pxe::takes_station) && address == own.address)
                || (takes(pxe::takes_broadcast) && is_for_all) || (takes(pxe::takes_all_multicast) && is_group)
                || std::ranges::any_of(filter.list | std::views::take(filter.count), [&](const pxe::address& entry) {
                       return get32(entry, 0) == address;
                   });
        };

        const auto is_wanted = [&](const ip_stack::datagram& came) {
            const auto fits = has(pxe::use_filter) ? passes_filter(came.to)
                                                   : has(pxe::any_destination) || came.to == to;

            return fits && (has(pxe::any_source) || came.from == from)
                && (has(pxe::any_source_port) || came.from_port == from_port);
        };

        if (port == ip_stack::every_port)
        {
            this->network_stack.open_every_port();
        }
        else
        {
            this->network_stack.open_port(port);
        }

        const auto closes = utils::finally([&] { this->network_stack.close_port(port); });
        auto& arrived = *this->network_stack.find_port(port);
        const auto end = this->machine_time() + datagram_patience;

        while (co_await this->wait_on_network([&arrived] { return !arrived.came.empty(); }, end))
        {
            const auto came = std::move(arrived.came.front());
            arrived.came.pop_front();

            if (!is_wanted(came))
            {
                continue;
            }

            if (!co_await this->show_packet(pxe::on_udp_read, true, came.data))
            {
                co_return uefi::aborted;
            }

            const auto put_unless_null = [this](const uint64_t place, const auto& value) {
                if (place != 0)
                {
                    this->write(place, value);
                }
            };

            put_unless_null(wanted.to, address_of(came.to));
            put_unless_null(wanted.to_port, came.to_port);
            put_unless_null(wanted.from, address_of(came.from));
            put_unless_null(wanted.from_port, came.from_port);

            const auto header_room = wanted.header_size != 0 ? this->read<uint64_t>(wanted.header_size) : 0;
            const auto header = std::min<uint64_t>(header_room, came.data.size());

            if (wanted.header_size != 0)
            {
                this->write_memory(wanted.header, came.data.data(), static_cast<size_t>(header));
                this->write<uint64_t>(wanted.header_size, header);
            }

            const auto rest = came.data.size() - header;
            const auto room = this->read<uint64_t>(wanted.size);

            this->write<uint64_t>(wanted.size, rest);

            if (rest > room)
            {
                co_return uefi::buffer_too_small;
            }

            this->write_memory(wanted.buffer, came.data.data() + header, static_cast<size_t>(rest));

            co_return uefi::success;
        }

        co_return uefi::timeout;
    }

    guest_task<uefi::status> uefi_emulator::impl::resolve_address(const uint32_t address, const uint64_t result)
    {
        constexpr uint64_t longest = 6 * second;

        const auto find = [&] {
            return this->network_stack.card_of(address, this->machine_time());
        };

        find();

        const auto found = co_await this->wait_on_network(
            [&] { return this->network_stack.neighbours().contains(address) || this->network_stack.gave_up(address); },
            this->machine_time() + longest
        );

        this->note_neighbours();

        if (!found || this->network_stack.gave_up(address))
        {
            co_return uefi::timeout;
        }

        if (result != 0)
        {
            pxe::card_address card{};
            std::ranges::copy(*find(), card.begin());
            this->write(result, card);
        }

        co_return uefi::success;
    }

    // --[ Settings
    // ]----------------------------------------------------------------------------------------------------

    uefi::status uefi_emulator::impl::set_ip_filter(const call& c)
    {
        if (c.arg(1) == 0)
        {
            return uefi::invalid_parameter;
        }

        const auto filter = this->read<pxe::ip_filter>(c.arg(1));
        const auto takes_all = (filter.filters & pxe::takes_all) != 0;

        if ((filter.filters & ~pxe::all_filters) != 0 || filter.count > filter.list.size()
            || (takes_all && (filter.filters != pxe::takes_all || filter.count != 0)))
        {
            return uefi::invalid_parameter;
        }

        ip_stack::reception wanted{.everything = takes_all, .groups = (filter.filters & pxe::takes_all_multicast) != 0};

        for (const auto& entry : filter.list | std::views::take(filter.count))
        {
            const auto address = get32(entry, 0);

            if (address == 0 || address == 0xFFFFFFFF)
            {
                return uefi::invalid_parameter;
            }

            wanted.further.push_back(address);
        }

        const auto takes_groups = wanted.groups
            || std::ranges::any_of(wanted.further, [](const uint32_t address) { return !is_for_one(address); });

        this->change_network_mode([&](snp::mode_data& now) {
            now.receive_filter_setting = snp::receive_unicast | snp::receive_broadcast
                | (takes_all ? snp::receive_promiscuous : 0) | (takes_groups ? snp::receive_promiscuous_multicast : 0);
        });

        this->filter_received();
        this->network_stack.also_take(std::move(wanted));
        this->set_base_code_mode(offsetof(pxe::mode_data, filter), filter);

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::set_base_code_parameters(const call& c)
    {
        const auto told = [&](const size_t index) {
            return c.arg(index) != 0 ? std::optional{this->read<uint8_t>(c.arg(index))} : std::nullopt;
        };

        const auto time_to_live = told(3);
        const auto calls_back = told(5);

        if (time_to_live == 0
            || (calls_back.value_or(0) != 0
                && !this->find_protocol(this->base_code.handle, uefi::guids::pxe_base_code_callback).has_value()))
        {
            return uefi::invalid_parameter;
        }

        const std::array<std::pair<std::optional<uint8_t>, size_t>, 5> changes{
            {
                {told(1), offsetof(pxe::mode_data, auto_arp)},
                {told(2), offsetof(pxe::mode_data, send_guid)},
                {time_to_live, offsetof(pxe::mode_data, time_to_live)},
                {told(4), offsetof(pxe::mode_data, type_of_service)},
                {calls_back, offsetof(pxe::mode_data, make_callbacks)},
            },
        };

        for (const auto& [value, field] : changes)
        {
            if (value)
            {
                this->set_base_code_mode(field, *value);
            }
        }

        this->network_stack.set_header(
            this->read<uint8_t>(this->base_code.mode + offsetof(pxe::mode_data, time_to_live)),
            this->read<uint8_t>(this->base_code.mode + offsetof(pxe::mode_data, type_of_service))
        );

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::set_station(const call& c)
    {
        const auto told = [&](const size_t index) {
            return c.arg(index) != 0 ? std::optional{get32(this->read<std::array<uint8_t, 4>>(c.arg(index)), 0)}
                                     : std::nullopt;
        };

        const auto address = told(1);
        const auto mask = told(2);

        if ((address && !is_for_one(*address)) || (mask && !is_mask(*mask)))
        {
            return uefi::invalid_parameter;
        }

        auto own = this->network_stack.configuration();
        own.address = address.value_or(own.address);
        own.mask = mask.value_or(own.mask);
        this->set_base_code_mode(offsetof(pxe::mode_data, station), address_of(own.address));
        this->set_base_code_mode(offsetof(pxe::mode_data, mask), address_of(own.mask));
        this->network_stack.configure(std::move(own));

        return uefi::success;
    }

    uefi::status uefi_emulator::impl::set_packets(const call& c)
    {
        constexpr size_t kinds = std::tuple_size_v<decltype(pxe::mode_data::packets)>;

        for (size_t i = 0; i < kinds; ++i)
        {
            if (const auto valid = c.arg(1 + i))
            {
                this->set_base_code_mode(pxe::validity_flags + i, this->read<uint8_t>(valid));
            }

            if (const auto packet = c.arg(1 + kinds + i))
            {
                this->set_base_code_mode(
                    offsetof(pxe::mode_data, packets) + i * sizeof(pxe::packet), this->read<pxe::packet>(packet)
                );
            }
        }

        return uefi::success;
    }

    // --[ The protocols
    // ]-----------------------------------------------------------------------------------------------

    void uefi_emulator::impl::build_base_code(std::vector<uint8_t> behind)
    {
        auto& driver = this->base_code;
        driver.protocol = this->allocate_firmware(pxe::size);
        driver.mode = this->allocate_firmware(sizeof(pxe::mode_data));
        driver.loader = this->allocate_firmware(sizeof(uint64_t));
        driver.shown_packet = this->allocate_firmware(sizeof(pxe::packet));

        this->write(driver.mode, pxe::mode_data{});
        this->write<uint64_t>(driver.protocol, pxe::revision_value);
        this->write<uint64_t>(driver.protocol + pxe::mode, driver.mode);

        const auto when_started = [this](handler function) -> handler {
            return [this, function = std::move(function)](call& c) {
                if (c.arg(0) != this->base_code.protocol)
                {
                    return uefi::invalid_parameter;
                }

                if (this->read<uint8_t>(this->base_code.mode) == 0)
                {
                    return uefi::not_started;
                }

                return this->packet_driver.memory == 0 ? uefi::device_error : function(c);
            };
        };

        const auto address_at = [this](const uint64_t place) {
            return get32(this->read<std::array<uint8_t, 4>>(place), 0);
        };

        std::map<std::string_view, handler> handlers{};

        handlers["Start"] = [this](call& c) {
            return c.arg(0) == this->base_code.protocol ? this->start_base_code(c.arg<uint8_t>(1) != 0)
                                                        : uefi::invalid_parameter;
        };

        handlers["Stop"] = [this](call& c) {
            if (c.arg(0) != this->base_code.protocol)
            {
                return uefi::invalid_parameter;
            }

            if (this->read<uint8_t>(this->base_code.mode) == 0)
            {
                return uefi::not_started;
            }

            this->stop_base_code();

            return uefi::success;
        };

        handlers["Dhcp"] = when_started([this](call& c) { return this->run_task(c, this->get_station_address()); });

        handlers["Mtftp"] = when_started([this, address_at](call& c) {
            const auto operation = c.arg<uint32_t>(1);
            const auto size_place = c.arg(4);
            const auto block_size = c.arg(5) != 0 ? this->read<uint64_t>(c.arg(5)) : largest_block_size;
            const auto keeps_nothing = c.arg<uint8_t>(9) != 0;

            const auto calls_back = this->read<uint8_t>(this->base_code.mode + offsetof(pxe::mode_data, make_callbacks))
                != 0;

            if (operation < pxe::tftp_size || operation > pxe::mtftp_directory || size_place == 0 || c.arg(6) == 0
                || c.arg(7) == 0 || block_size < smallest_block_size || !is_for_one(address_at(c.arg(6))))
            {
                return uefi::invalid_parameter;
            }

            if (operation != pxe::tftp_size && operation != pxe::tftp_read)
            {
                this->log.warn(
                    "PxeBaseCode.Mtftp only reads files by TFTP, and not what operation %u is, called from %s\n",
                    operation,
                    c.caller().c_str()
                );

                return uefi::unsupported;
            }

            const auto reads = operation == pxe::tftp_read;

            if (reads && (keeps_nothing ? !calls_back : c.arg(2) == 0))
            {
                return uefi::invalid_parameter;
            }

            file_request wanted{
                .server = address_at(c.arg(6)),
                .name = this->letters_at(c.arg(7), longest_name),
                .block_size = static_cast<uint32_t>(std::min<uint64_t>(block_size, largest_block_size)),
                .asks_size = !reads,
            };

            if (reads && !keeps_nothing)
            {
                wanted.buffer = c.arg(2);
                wanted.room = this->read<uint64_t>(size_place);
            }

            return this->run_task(c, this->transfer_file(std::move(wanted), size_place));
        });

        handlers["UdpWrite"] = when_started([this, address_at](call& c) {
            const auto flags = c.arg<uint16_t>(1);
            const auto header_size = c.arg(7) != 0 ? this->read<uint64_t>(c.arg(7)) : 0;
            const auto picks_port = c.arg(6) == 0 || (flags & pxe::any_source_port) != 0;

            if (c.arg(2) == 0 || c.arg(3) == 0 || c.arg(9) == 0 || c.arg(10) == 0
                || (c.arg(7) != 0 && (header_size == 0 || c.arg(8) == 0)))
            {
                return uefi::invalid_parameter;
            }

            const auto size = this->read<uint64_t>(c.arg(9));

            if (header_size > pxe::largest_datagram || size > pxe::largest_datagram - header_size)
            {
                return uefi::bad_buffer_size;
            }

            ip_stack::datagram message{
                .from = c.arg(5) != 0 ? address_at(c.arg(5)) : this->network_stack.configuration().address,
                .to = address_at(c.arg(2)),
                .to_port = this->read<uint16_t>(c.arg(3)),
                .data = std::vector<uint8_t>(static_cast<size_t>(header_size + size)),
            };

            this->read_memory(c.arg(8), message.data.data(), static_cast<size_t>(header_size));
            this->read_memory(c.arg(10), message.data.data() + header_size, static_cast<size_t>(size));
            message.from_port = picks_port ? this->network_stack.free_port() : this->read<uint16_t>(c.arg(6));

            if (picks_port && c.arg(6) != 0)
            {
                this->write(c.arg(6), message.from_port);
            }

            return this->run_task(c, this->write_datagram(std::move(message)));
        });

        handlers["UdpRead"] = when_started([this](call& c) {
            const datagram_wish wanted{
                .flags = c.arg<uint16_t>(1),
                .to = c.arg(2),
                .to_port = c.arg(3),
                .from = c.arg(4),
                .from_port = c.arg(5),
                .header_size = c.arg(6),
                .header = c.arg(7),
                .size = c.arg(8),
                .buffer = c.arg(9),
            };

            const auto needs = [&wanted](const uint16_t unless, const uint64_t place) {
                return (wanted.flags & unless) == 0 && place == 0;
            };

            const auto has_no_header = wanted.header_size != 0
                && (this->read<uint64_t>(wanted.header_size) == 0 || wanted.header == 0);

            if (needs(pxe::any_destination_port, wanted.to_port) || needs(pxe::any_source, wanted.from)
                || needs(pxe::any_source_port, wanted.from_port) || has_no_header || wanted.size == 0
                || wanted.buffer == 0)
            {
                return uefi::invalid_parameter;
            }

            return this->run_task(c, this->read_datagram(wanted));
        });

        handlers["Arp"] = when_started([this, address_at](call& c) {
            const auto address = c.arg(1) != 0 ? address_at(c.arg(1)) : 0;

            return is_for_one(address) ? this->run_task(c, this->resolve_address(address, c.arg(2)))
                                       : uefi::invalid_parameter;
        });

        handlers["SetIpFilter"] = when_started([this](call& c) { return this->set_ip_filter(c); });
        handlers["SetParameters"] = when_started([this](call& c) { return this->set_base_code_parameters(c); });
        handlers["SetStationIp"] = when_started([this](call& c) { return this->set_station(c); });
        handlers["SetPackets"] = when_started([this](call& c) { return this->set_packets(c); });

        this->fill_table(driver.protocol, pxe::first_service, "PxeBaseCode", pxe::names, handlers);

        constexpr std::array<std::string_view, 1> loader_names{"LoadFile"};
        std::map<std::string_view, handler> loader_handlers{};

        loader_handlers["LoadFile"] = [this](call& c) {
            if (c.arg(0) != this->base_code.loader || c.arg(1) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            // Only the boot manager starts from here (UEFI 2.10, 13.1).
            return c.arg<uint8_t>(2) != 0 ? this->run_task(c, this->load_from_network(c.arg(3), c.arg(4)))
                                          : uefi::unsupported;
        };

        this->fill_table(driver.loader, 0, "LoadFile", loader_names, loader_handlers);

        // The card with IPv4 whose addresses are yet to be told by DHCP.
        constexpr size_t addresses_and_ports = 23;

        this->web_loader.behind = behind;

        uefi::put_node(
            behind,
            uefi::device_path::type_messaging,
            uefi::device_path::subtype_ipv4,
            std::array<uint8_t, addresses_and_ports>{}
        );

        this->install_protocol(
            driver.handle,
            uefi::guids::device_path,
            this->add_bus_path(std::pair{network_card::pci_device, uint8_t{0}}, behind)
        );

        this->install_protocol(driver.handle, uefi::guids::pxe_base_code, driver.protocol);
        this->install_protocol(driver.handle, uefi::guids::load_file, driver.loader);

        // Boot programs look for the card where they were loaded from.
        this->install_protocol(driver.handle, uefi::guids::simple_network, this->packet_driver.protocol);

        this->build_web_loader();
    }
}
