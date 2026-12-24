#include "uefi_lan.hpp"

#include "uefi_packets.hpp"

#include <algorithm>
#include <charconv>

// The router's server for files, TFTP (RFC 1350) with the options of RFC 2347 to 2349 and 7440, and what a machine that
// starts from the network is told of it. Its files are there to be read only.

namespace sogen::uefi
{
    namespace
    {
        using namespace packets;

        constexpr uint16_t read_request = 1;
        constexpr uint16_t write_request = 2;
        constexpr uint16_t data_block = 3;
        constexpr uint16_t confirmation = 4;
        constexpr uint16_t failure = 5;
        constexpr uint16_t options_taken = 6;

        constexpr uint16_t not_found = 1;
        constexpr uint16_t not_allowed = 2;
        constexpr uint16_t illegal = 4;
        constexpr uint16_t unknown_transfer = 5;

        constexpr size_t block_header = 4;
        constexpr uint32_t plain_block_size = 512;
        constexpr uint32_t smallest_block_size = 8;
        constexpr uint32_t largest_block_size = largest_packet - packet_header - datagram_header - block_header;
        constexpr uint32_t largest_window = 64;

        constexpr uint64_t patience = 1'000'000'000;
        constexpr uint32_t most_resends = 8;
        constexpr size_t most_transfers = 0x100;
        constexpr uint16_t first_transfer_port = 0xC000;
        constexpr uint16_t transfer_ports = 0x2000;

        // The texts of a request: a name, a mode and options with their values, each with a zero behind it.
        std::vector<std::string> texts_of(const std::span<const uint8_t> data)
        {
            std::vector<std::string> texts{};

            for (auto at = data.begin(); at != data.end();)
            {
                const auto end = std::find(at, data.end(), uint8_t{0});

                if (end == data.end())
                {
                    break;
                }

                texts.emplace_back(at, end);
                at = end + 1;
            }

            return texts;
        }

        std::string lower(std::string text)
        {
            std::ranges::transform(text, text.begin(), [](const char c) {
                return c >= 'A' && c <= 'Z' ? static_cast<char>(c | 0x20) : c;
            });

            return text;
        }

        std::optional<uint32_t> number_of(const std::string_view text)
        {
            uint32_t value{};
            const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);

            return error == std::errc{} && end == text.data() + text.size() ? std::optional{value} : std::nullopt;
        }

        void add_text(bytes& data, const std::string_view text)
        {
            add(data, text);
            data.push_back(0);
        }
    }

    void virtual_lan::name_boot_file(
        std::vector<uint8_t>& reply,
        const uint8_t server_option,
        const uint8_t file_option,
        const bool as_page
    ) const
    {
        constexpr size_t next_server_field = 20;
        constexpr size_t file_field = 108;
        constexpr size_t file_field_size = 128;

        const auto name = (as_page ? "http://" + address_text(router) + "/" : std::string{}) + this->host_.boot_file;

        set16(reply, next_server_field, static_cast<uint16_t>(router >> 16));
        set16(reply, next_server_field + 2, static_cast<uint16_t>(router & 0xFFFF));
        std::copy_n(name.begin(), std::min(name.size(), file_field_size - 1), reply.begin() + file_field);

        const auto add_option = [&reply](const uint8_t option, const std::string_view text) {
            reply.push_back(option);
            reply.push_back(static_cast<uint8_t>(std::min<size_t>(text.size(), 0xFF)));
            add(reply, text.substr(0, 0xFF));
        };

        add_option(server_option, address_text(router));
        add_option(file_option, name);
    }

    void virtual_lan::refuse_transfer(
        const packet& asked,
        const uint16_t from_port,
        const uint16_t code,
        const std::string_view why
    )
    {
        bytes message{};
        add16(message, failure);
        add16(message, code);
        add_text(message, why);
        this->send_datagram(asked, from_port, message);
    }

    void virtual_lan::begin_transfer(const packet& asked, const std::span<const uint8_t> question)
    {
        const auto port = static_cast<uint16_t>(first_transfer_port + this->last_transfer_);

        this->last_transfer_ = static_cast<uint16_t>((this->last_transfer_ + 1) % transfer_ports);

        const auto kind = question.size() < 2 ? uint16_t{} : get16(question, 0);

        if (kind == write_request)
        {
            this->refuse_transfer(asked, port, not_allowed, "Files can only be read");
            return;
        }

        const auto texts = kind == read_request ? texts_of(question.subspan(2)) : std::vector<std::string>{};

        if (texts.size() < 2)
        {
            this->refuse_transfer(asked, port, illegal, "No such request");
            return;
        }

        auto file = this->host_.file(texts[0]);

        this->log(
            "TFTP " + readable(texts[0]) + ": "
            + (file ? std::to_string(file->size()) + " bytes" : "there is no such file")
        );

        if (!file)
        {
            this->refuse_transfer(asked, port, not_found, "File not found");
            return;
        }

        if (this->transfers_.size() >= most_transfers)
        {
            return;
        }

        auto& begun = this->transfers_[port];

        begun = {
            .card = asked.from_card,
            .to = asked.from,
            .to_port = get16(asked.body, 0),
            .from = asked.to,
            .block_size = plain_block_size,
            .window = 1,
            .file = std::move(*file),
        };

        const auto take_option = [&begun](const std::string_view name, const uint32_t value) {
            add_text(begun.options, name);
            add_text(begun.options, std::to_string(value));

            return value;
        };

        for (size_t i = 2; i + 1 < texts.size(); i += 2)
        {
            const auto name = lower(texts[i]);
            const auto value = number_of(texts[i + 1]);

            if (name == "blksize" && value && *value >= smallest_block_size)
            {
                begun.block_size = take_option(name, std::min(*value, largest_block_size));
            }
            else if (name == "windowsize" && value && *value >= 1)
            {
                begun.window = take_option(name, std::min(*value, largest_window));
            }
            else if (name == "tsize")
            {
                take_option(name, static_cast<uint32_t>(begun.file.size()));
            }
        }

        this->send_blocks(port, begun);
    }

    void virtual_lan::send_blocks(const uint16_t port, transfer& under_way)
    {
        bytes ports{};
        add16(ports, under_way.to_port);
        add16(ports, port);

        const packet to{.from_card = under_way.card, .from = under_way.to, .to = under_way.from, .body = ports};

        under_way.resend_at = this->now_ + (patience << std::min(under_way.resends, 4U));

        if (!under_way.options.empty())
        {
            bytes message{};
            add16(message, options_taken);
            add(message, under_way.options);
            this->send_datagram(to, port, message);

            return;
        }

        // The last block is the one that is not full, if need be an empty one.
        const auto last = under_way.file.size() / under_way.block_size + 1;

        for (auto block = under_way.confirmed + 1;
             block <= std::min<uint64_t>(under_way.confirmed + under_way.window, last);
             ++block)
        {
            const auto begin = static_cast<size_t>((block - 1) * under_way.block_size);
            const auto size = std::min<size_t>(under_way.block_size, under_way.file.size() - begin);
            bytes message{};

            message.reserve(block_header + size);
            add16(message, data_block);
            add16(message, static_cast<uint16_t>(block));
            add(message, std::span<const uint8_t>{under_way.file}.subspan(begin, size));
            this->send_datagram(to, port, message);
        }
    }

    void virtual_lan::go_on_with_transfer(
        transfer& under_way,
        const packet& asked,
        const std::span<const uint8_t> message
    )
    {
        const auto port = get16(asked.body, 2);

        if (asked.from != under_way.to || get16(asked.body, 0) != under_way.to_port)
        {
            this->refuse_transfer(asked, port, unknown_transfer, "Unknown transfer ID");
            return;
        }

        if (message.size() < block_header || get16(message, 0) != confirmation)
        {
            // Whatever else comes ends it, and nothing answers to an error (RFC 1350, 7).
            this->transfers_.erase(port);
            return;
        }

        const auto confirmed = get16(message, 2);

        if (!under_way.options.empty())
        {
            if (confirmed == 0)
            {
                under_way.options.clear();
                under_way.resends = 0;
                this->send_blocks(port, under_way);
            }

            return;
        }

        // The numbers of blocks go round; one that was confirmed before sends nothing, or each would go out twice from
        // there on (RFC 1123, 4.2.3.1).
        const auto further = static_cast<uint16_t>(confirmed - static_cast<uint16_t>(under_way.confirmed));

        if (further == 0 || further > under_way.window)
        {
            return;
        }

        under_way.confirmed += further;
        under_way.resends = 0;

        if (under_way.confirmed > under_way.file.size() / under_way.block_size)
        {
            this->transfers_.erase(port);
            return;
        }

        this->send_blocks(port, under_way);
    }

    void virtual_lan::service_transfers()
    {
        for (auto entry = this->transfers_.begin(); entry != this->transfers_.end();)
        {
            auto& [port, under_way] = *entry;

            if (under_way.resend_at > this->now_)
            {
                ++entry;
                continue;
            }

            if (++under_way.resends > most_resends)
            {
                entry = this->transfers_.erase(entry);
                continue;
            }

            this->send_blocks(port, under_way);
            ++entry;
        }
    }
}
